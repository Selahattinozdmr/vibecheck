package scanner

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
)

// defaultExcludeDirs are never descended into, regardless of rule-specific
// path filters — dependency trees, build output, and VCS metadata are never
// what "vibe coding" security review is about, and walking them (node_modules
// especially) would dominate scan time for no benefit.
var defaultExcludeDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
	"dist":         true,
	"build":        true,
	".next":        true,
	".nuxt":        true,
	".venv":        true,
	"venv":         true,
	"__pycache__":  true,
	"target":       true,
	".terraform":   true,
	"coverage":     true,
	".turbo":       true,
}

// maxFileSize skips files larger than this — source files worth scanning for
// secrets or auth bugs are never this big, and it keeps a scan from choking
// on committed datasets, media, or lockfile-adjacent blobs.
const maxFileSize = 5 * 1024 * 1024 // 5MB

// WalkFiles returns every regular file under root worth scanning, as paths
// relative to root using forward slashes, skipping default-excluded
// directories, oversized files, and files that look binary.
func WalkFiles(root string) ([]string, error) {
	var files []string

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			// A single unreadable file/dir shouldn't abort the whole scan.
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		if d.IsDir() {
			if path != root && defaultExcludeDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}

		info, err := d.Info()
		if err != nil || info.Size() > maxFileSize || info.Size() == 0 {
			return nil
		}

		if looksBinary(path) {
			return nil
		}

		rel, err := filepath.Rel(root, path)
		if err != nil {
			return nil
		}
		files = append(files, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		return nil, err
	}
	return files, nil
}

// looksBinary sniffs the first 512 bytes for a NUL byte, the same heuristic
// git and file(1) use — good enough to skip images, archives, and compiled
// artifacts without a full content-type table.
func looksBinary(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return true
	}
	defer f.Close()

	buf := make([]byte, 512)
	n, _ := f.Read(buf)
	return bytes.IndexByte(buf[:n], 0) != -1
}
