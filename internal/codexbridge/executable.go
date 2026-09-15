package codexbridge

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

// Resolve on each bridge start: desktop app updates replace the versioned bin
// directory while an independently launched backend may have a stale PATH.
// Only use the service administrator's environment and per-user installation;
// never search the conversation workspace, other users, or HTTP-provided paths.
func resolveCodexExecutable() (string, error) {
	return findCodexExecutable(os.Getenv("CYBERSTRIKE_CODEX_BIN"), runtime.GOOS, os.Getenv("LOCALAPPDATA"), exec.LookPath)
}

func findCodexExecutable(override, goos, localAppData string, lookPath func(string) (string, error)) (string, error) {
	if override = strings.TrimSpace(override); override != "" {
		bin, err := lookPath(override)
		if err != nil {
			return "", fmt.Errorf("CYBERSTRIKE_CODEX_BIN 指定的 Codex CLI 不可用，请检查路径（不是登录错误）: %w", err)
		}
		if goos == "windows" && !strings.EqualFold(filepath.Ext(bin), ".exe") {
			return "", errors.New("CYBERSTRIKE_CODEX_BIN 必须指向原生 codex.exe，不能使用 .cmd 或 .ps1 启动脚本")
		}
		return bin, nil
	}
	name := "codex"
	if goos == "windows" {
		name = "codex.exe" // os/exec cannot directly start npm's codex.cmd shim.
	}
	if bin, err := lookPath(name); err == nil {
		return bin, nil
	}
	if goos == "windows" && filepath.IsAbs(strings.TrimSpace(localAppData)) {
		root := filepath.Join(localAppData, "OpenAI", "Codex", "bin")
		entries, _ := os.ReadDir(root)
		type candidate struct {
			path string
			info os.FileInfo
		}
		var candidates []candidate
		for _, entry := range entries {
			// Do not select an incomplete desktop update, follow a directory
			// symlink, or recursively discover executables in arbitrary folders.
			if !entry.IsDir() || strings.HasPrefix(entry.Name(), ".") || entry.Type()&os.ModeSymlink != 0 {
				continue
			}
			path := filepath.Join(root, entry.Name(), "codex.exe")
			info, err := os.Lstat(path)
			if err == nil && info.Mode().IsRegular() {
				candidates = append(candidates, candidate{path, info})
			}
		}
		sort.Slice(candidates, func(i, j int) bool {
			if candidates[i].info.ModTime().Equal(candidates[j].info.ModTime()) {
				return candidates[i].path < candidates[j].path
			}
			return candidates[i].info.ModTime().After(candidates[j].info.ModTime())
		})
		if len(candidates) > 0 {
			return candidates[0].path, nil
		}
	}
	return "", errors.New("未找到 Codex CLI：请为运行 CyberStrikeAI 的用户安装 Codex，或设置 CYBERSTRIKE_CODEX_BIN 为可执行文件的完整路径；当前错误发生在程序查找阶段，尚未检查登录状态")
}
