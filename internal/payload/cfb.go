package payload

// Minimal MS-CFB (Compound File Binary) v3 writer used by the macro-enabled
// document builder. It emits a valid compound file with a root storage, one
// level of sub-storages, and streams of any size (small streams go through the
// mini stream / mini FAT, large streams through the regular FAT). The writer is
// deliberately self-contained: the project has no CFB dependency and the
// generated vbaProject.bin is the only consumer.

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"
	"unicode/utf16"
)

const (
	cfbSectorSize     = 512
	cfbMiniSectorSize = 64
	cfbMiniCutoff     = 4096
	cfbEndOfChain     = 0xFFFFFFFE
	cfbFreeSect       = 0xFFFFFFFF
	cfbFATSect        = 0xFFFFFFFD
	cfbDIFSect        = 0xFFFFFFFC
	cfbNoStream       = 0xFFFFFFFF
)

type cfbNode struct {
	name     string
	typ      byte // 1 storage, 2 stream, 5 root
	data     []byte
	children []*cfbNode

	// computed during serialization
	left, right, child int
	color              byte // 0 red, 1 black (MS-CFB directory colour)
	start              uint32
	size               uint64
}

func cfbNameLess(a, b string) bool {
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	if len(ua) != len(ub) {
		return len(ua) < len(ub)
	}
	for i := range ua {
		ca, cb := ua[i], ub[i]
		if ca >= 'a' && ca <= 'z' {
			ca -= 'a' - 'A'
		}
		if cb >= 'a' && cb <= 'z' {
			cb -= 'a' - 'A'
		}
		if ca != cb {
			return ca < cb
		}
	}
	return false
}

// buildCFBTree builds a balanced binary search tree over the children of one
// storage and returns the root node index (or -1 for an empty storage).
func buildCFBTree(nodes []*cfbNode, ids []int) int {
	if len(ids) == 0 {
		return -1
	}
	sort.Slice(ids, func(i, j int) bool {
		return cfbNameLess(nodes[ids[i]].name, nodes[ids[j]].name)
	})
	mid := len(ids) / 2
	root := ids[mid]
	nodes[root].left = buildCFBTree(nodes, ids[:mid])
	nodes[root].right = buildCFBTree(nodes, ids[mid+1:])
	return root
}

// cfbColorTree gives the balanced BST returned by buildCFBTree valid red-black
// colours (root black, no two red nodes in a row, equal black height on every
// root-to-leaf path). MS-CFB requires the sibling tree to be a red-black tree;
// colouring every entry black happened to work for the 3-entry Word VBA tree
// but not for the 4-entry Excel tree, whose left branch is one level deeper.
// Returns the subtree's black height (nil = 0).
func cfbColorTree(nodes []*cfbNode, id int) int {
	if id < 0 {
		return 0
	}
	n := nodes[id]
	n.color = 1
	lh := cfbColorTree(nodes, n.left)
	rh := cfbColorTree(nodes, n.right)
	switch {
	case lh == rh:
		return lh + 1
	case lh == rh+1 && n.left >= 0:
		// The left branch is taller: its root takes the red slot, which
		// removes exactly one black level from every path through it. Its
		// own children are still black at this point, so no red-red edge.
		nodes[n.left].color = 0
		return lh
	case rh == lh+1 && n.right >= 0:
		nodes[n.right].color = 0
		return rh
	default:
		// buildCFBTree splits on the midpoint, so heights differ by at most
		// one; this branch is unreachable for such trees.
		if lh > rh {
			return lh + 1
		}
		return rh + 1
	}
}

func writeCFBDirEntry(dst []byte, n *cfbNode) {
	for i := range dst {
		dst[i] = 0
	}
	u := utf16.Encode([]rune(n.name))
	if len(u) > 31 {
		u = u[:31]
	}
	for i, c := range u {
		binary.LittleEndian.PutUint16(dst[i*2:], c)
	}
	binary.LittleEndian.PutUint16(dst[64:66], uint16((len(u)+1)*2))
	dst[66] = n.typ
	dst[67] = n.color
	putID := func(off int, id int) {
		if id < 0 {
			binary.LittleEndian.PutUint32(dst[off:], cfbNoStream)
		} else {
			binary.LittleEndian.PutUint32(dst[off:], uint32(id))
		}
	}
	putID(68, n.left)
	putID(72, n.right)
	putID(76, n.child)
	// CLSID (80..96), state bits (96..100), timestamps (100..116) stay zero.
	binary.LittleEndian.PutUint32(dst[116:], n.start)
	binary.LittleEndian.PutUint64(dst[120:], n.size)
}

// buildCFB serializes a tree of nodes into a CFB v3 byte stream.
func buildCFB(root *cfbNode) ([]byte, error) {
	if root == nil || root.typ != 5 {
		return nil, fmt.Errorf("cfb: root node required")
	}
	// Flatten the tree in pre-order; the root is always directory entry 0.
	var nodes []*cfbNode
	var add func(n *cfbNode)
	add = func(n *cfbNode) {
		nodes = append(nodes, n)
		for _, c := range n.children {
			add(c)
		}
	}
	add(root)
	if len(nodes) > 0xFFFF {
		return nil, fmt.Errorf("cfb: too many directory entries")
	}
	// Assign directory indices and build the sibling trees.
	index := make(map[*cfbNode]int, len(nodes))
	for i, n := range nodes {
		index[n] = i
	}
	for _, n := range nodes {
		n.left, n.right, n.child = -1, -1, -1
		n.color = 1 // black until the sibling-tree colouring marks a red slot
	}
	for _, n := range nodes {
		if n.typ == 1 || n.typ == 5 {
			ids := make([]int, 0, len(n.children))
			for _, c := range n.children {
				ids = append(ids, index[c])
			}
			n.child = buildCFBTree(nodes, ids)
			cfbColorTree(nodes, n.child)
		}
	}

	var miniStream []byte
	var miniFAT []uint32
	var sectors [][]byte

	allocRegular := func(data []byte) uint32 {
		if len(data) == 0 {
			return cfbEndOfChain
		}
		start := uint32(len(sectors))
		for off := 0; off < len(data); off += cfbSectorSize {
			end := off + cfbSectorSize
			if end > len(data) {
				end = len(data)
			}
			sec := make([]byte, cfbSectorSize)
			copy(sec, data[off:end])
			sectors = append(sectors, sec)
		}
		return start
	}

	// Allocate stream payloads. Small streams live in the mini stream; large
	// streams get their own regular sector chain.
	for _, n := range nodes {
		if n.typ != 2 {
			continue
		}
		n.size = uint64(len(n.data))
		if len(n.data) < cfbMiniCutoff {
			startMini := uint32(len(miniStream) / cfbMiniSectorSize)
			n.start = startMini
			miniStream = append(miniStream, n.data...)
			for len(miniStream)%cfbMiniSectorSize != 0 {
				miniStream = append(miniStream, 0)
			}
			count := (len(n.data) + cfbMiniSectorSize - 1) / cfbMiniSectorSize
			for i := 0; i < count; i++ {
				idx := int(startMini) + i
				if i == count-1 {
					miniFAT = append(miniFAT, cfbEndOfChain)
				} else {
					miniFAT = append(miniFAT, uint32(idx+1))
				}
			}
		} else {
			n.start = allocRegular(n.data)
		}
	}

	// The root entry owns the mini stream container.
	if len(miniStream) > 0 {
		root.start = allocRegular(miniStream)
		root.size = uint64(len(miniStream))
	} else {
		root.start = cfbEndOfChain
		root.size = 0
	}

	// Mini FAT sectors.
	miniFATSectorCount := (len(miniFAT) + 127) / 128
	miniFATStart := uint32(cfbEndOfChain)
	if miniFATSectorCount > 0 {
		miniFATStart = uint32(len(sectors))
		for i := 0; i < miniFATSectorCount; i++ {
			sec := make([]byte, cfbSectorSize)
			for j := 0; j < 128; j++ {
				idx := i*128 + j
				v := uint32(cfbFreeSect)
				if idx < len(miniFAT) {
					v = miniFAT[idx]
				}
				binary.LittleEndian.PutUint32(sec[j*4:], v)
			}
			sectors = append(sectors, sec)
		}
	}

	// Directory sectors (4 entries per sector).
	dirSectorCount := (len(nodes) + 3) / 4
	dirStart := uint32(len(sectors))
	for i := 0; i < dirSectorCount; i++ {
		sec := make([]byte, cfbSectorSize)
		for j := 0; j < 4; j++ {
			idx := i*4 + j
			if idx < len(nodes) {
				writeCFBDirEntry(sec[j*128:(j+1)*128], nodes[idx])
			}
		}
		sectors = append(sectors, sec)
	}

	// FAT sectors. Iterate because FAT sectors themselves occupy sectors.
	dataSectorCount := len(sectors)
	fatSectorCount := 0
	for {
		need := (dataSectorCount + fatSectorCount + 127) / 128
		if need == fatSectorCount {
			break
		}
		fatSectorCount = need
	}
	if fatSectorCount > 109 {
		return nil, fmt.Errorf("cfb: file too large for a header-only DIFAT")
	}
	fatStart := uint32(dataSectorCount)
	fat := make([]uint32, fatSectorCount*128)
	for i := range fat {
		fat[i] = cfbFreeSect
	}
	for i := 0; i < fatSectorCount; i++ {
		fat[int(fatStart)+i] = cfbFATSect
	}
	setChain := func(start uint32, count int) {
		for i := 0; i < count; i++ {
			idx := int(start) + i
			if i == count-1 {
				fat[idx] = cfbEndOfChain
			} else {
				fat[idx] = uint32(idx + 1)
			}
		}
	}
	for _, n := range nodes {
		if n.typ == 2 && len(n.data) >= cfbMiniCutoff {
			count := (len(n.data) + cfbSectorSize - 1) / cfbSectorSize
			setChain(n.start, count)
		}
	}
	if root.size > 0 {
		setChain(root.start, (int(root.size)+cfbSectorSize-1)/cfbSectorSize)
	}
	if miniFATSectorCount > 0 {
		setChain(miniFATStart, miniFATSectorCount)
	}
	setChain(dirStart, dirSectorCount)

	for i := 0; i < fatSectorCount; i++ {
		sec := make([]byte, cfbSectorSize)
		for j := 0; j < 128; j++ {
			binary.LittleEndian.PutUint32(sec[j*4:], fat[i*128+j])
		}
		sectors = append(sectors, sec)
	}

	header := make([]byte, cfbSectorSize)
	copy(header[0:8], []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1})
	binary.LittleEndian.PutUint16(header[24:26], 0x003E) // minor version
	binary.LittleEndian.PutUint16(header[26:28], 0x0003) // major version 3
	binary.LittleEndian.PutUint16(header[28:30], 0xFFFE) // little endian
	binary.LittleEndian.PutUint16(header[30:32], 0x0009) // 512-byte sectors
	binary.LittleEndian.PutUint16(header[32:34], 0x0006) // 64-byte mini sectors
	binary.LittleEndian.PutUint32(header[40:44], 0)      // v3: directory sector count is zero
	binary.LittleEndian.PutUint32(header[44:48], uint32(fatSectorCount))
	binary.LittleEndian.PutUint32(header[48:52], dirStart)
	binary.LittleEndian.PutUint32(header[52:56], 0) // transaction signature
	binary.LittleEndian.PutUint32(header[56:60], cfbMiniCutoff)
	binary.LittleEndian.PutUint32(header[60:64], miniFATStart)
	binary.LittleEndian.PutUint32(header[64:68], uint32(miniFATSectorCount))
	binary.LittleEndian.PutUint32(header[68:72], cfbEndOfChain) // no DIFAT sectors
	binary.LittleEndian.PutUint32(header[72:76], 0)
	for i := 0; i < 109; i++ {
		v := uint32(cfbFreeSect)
		if i < fatSectorCount {
			v = fatStart + uint32(i)
		}
		binary.LittleEndian.PutUint32(header[76+i*4:], v)
	}

	var out bytes.Buffer
	out.Write(header)
	for _, sec := range sectors {
		out.Write(sec)
	}
	return out.Bytes(), nil
}
