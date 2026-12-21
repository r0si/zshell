//go:build !windows
// +build !windows

package main

import "fmt"

// Live-process key recovery for WeChat 4.x and NTQQ is Windows-only: both
// clients keep their database keys only in the running process, and there is
// no portable way to enumerate/read another process's memory here. The error
// is explicit so the collector reports "unavailable on this platform" rather
// than "no contacts".
func wechat4ExtractKeys(roots []string) (map[string][]byte, error) {
	return nil, fmt.Errorf("WeChat 4.x database decryption needs a running Windows Weixin.exe client")
}

func qqNTQQExtractKeys(containers []string) (qqNTKeys, error) {
	return qqNTKeys{}, fmt.Errorf("NTQQ database decryption needs a running Windows QQ client")
}
