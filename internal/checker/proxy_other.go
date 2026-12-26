//go:build !windows

package checker

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

func readSystemProxy() (string, string) {
	if runtime.GOOS != "darwin" {
		return "", ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "scutil", "--proxy").Output()
	if err != nil {
		return "", ""
	}
	kv := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		parts := strings.SplitN(line, ":", 2)
		if len(parts) == 2 {
			kv[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
		}
	}
	if kv["HTTPSEnable"] == "1" && kv["HTTPSProxy"] != "" && kv["HTTPSPort"] != "" {
		raw := kv["HTTPSProxy"] + ":" + kv["HTTPSPort"]
		return raw, "http://" + raw
	}
	if kv["HTTPEnable"] == "1" && kv["HTTPProxy"] != "" && kv["HTTPPort"] != "" {
		raw := kv["HTTPProxy"] + ":" + kv["HTTPPort"]
		return raw, "http://" + raw
	}
	if kv["SOCKSEnable"] == "1" && kv["SOCKSProxy"] != "" && kv["SOCKSPort"] != "" {
		raw := kv["SOCKSProxy"] + ":" + kv["SOCKSPort"]
		return raw, "socks5://" + raw
	}
	return "", ""
}

func detectLocalProxyPorts() []string {
	ports := []int{7890, 7897, 7891, 10808, 10809, 2080, 1080, 6152, 6153}
	var open []string
	for _, p := range ports {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", p), 120*time.Millisecond)
		if err == nil {
			_ = c.Close()
			open = append(open, fmt.Sprintf("%d", p))
		}
	}
	return open
}

func detectTUNAdapters() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var found []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		low := strings.ToLower(iface.Name)
		if strings.HasPrefix(low, "utun") || strings.HasPrefix(low, "tun") || strings.Contains(low, "clash") || strings.Contains(low, "mihomo") {
			addrs, _ := iface.Addrs()
			for _, a := range addrs {
				if strings.HasPrefix(a.String(), "198.18.") || strings.HasPrefix(a.String(), "172.19.") {
					found = append(found, iface.Name)
					break
				}
			}
		}
	}
	return found
}
