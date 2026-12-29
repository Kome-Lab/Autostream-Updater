//go:build linux

package releasecapture

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// FilePort reads only fixed-name, private metadata files in an explicitly
// provided owner-selected directory. It does not qualify that directory as
// a protected original, independent store or live production source.
type FilePort struct {
	root *os.Root
	dev  uint64
	uid  uint32
}

func OpenProjectionRoot(path string) (*FilePort, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == string(os.PathSeparator) {
		return nil, errors.New("projection_root_required")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return nil, errors.New("projection_root_unavailable")
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) {
		return nil, errors.New("projection_root_unavailable")
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, errors.New("projection_root_unavailable")
	}
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(info, opened) || opened.Mode().Perm() != 0700 {
		_ = root.Close()
		return nil, errors.New("projection_root_unavailable")
	}
	return &FilePort{root: root, dev: uint64(st.Dev), uid: st.Uid}, nil
}

func (p *FilePort) Close() error {
	if p == nil || p.root == nil {
		return errors.New("projection_root_unavailable")
	}
	if err := p.root.Close(); err != nil {
		return errors.New("projection_root_close_failed")
	}
	return nil
}

func (p *FilePort) privateRegular(info os.FileInfo, maxBytes int) bool {
	if info == nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 ||
		info.Size() <= 0 || info.Size() > int64(maxBytes) {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == p.uid && uint64(st.Dev) == p.dev && st.Nlink == 1
}

func (p *FilePort) ReadFrame(ctx context.Context, role Role, maxBytes int) ([]byte, error) {
	unavailable := errors.New("projection_file_unavailable")
	if ctx == nil || ctx.Err() != nil || p == nil || p.root == nil || maxBytes <= 0 || maxBytes > 256*1024 {
		return nil, unavailable
	}
	rootInfo, err := p.root.Stat(".")
	if err != nil || !rootInfo.IsDir() || rootInfo.Mode().Perm() != 0700 {
		return nil, unavailable
	}
	rootStat, ok := rootInfo.Sys().(*syscall.Stat_t)
	if !ok || rootStat.Uid != p.uid || uint64(rootStat.Dev) != p.dev {
		return nil, unavailable
	}
	var name string
	switch role {
	case Historical:
		name = "historical-capture.json"
	case Current:
		name = "current-observation.json"
	default:
		return nil, unavailable
	}
	before, err := p.root.Lstat(name)
	if err != nil || !p.privateRegular(before, maxBytes) {
		return nil, unavailable
	}
	// Fixed leaf only; no creation, no symlink following, no FIFO blocking.
	file, err := p.root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, unavailable
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !p.privateRegular(opened, maxBytes) || !sameObservation(before, opened) {
		return nil, unavailable
	}
	data, err := io.ReadAll(io.LimitReader(file, int64(maxBytes)+1))
	if err != nil || len(data) > maxBytes || int64(len(data)) != opened.Size() || ctx.Err() != nil {
		return nil, unavailable
	}
	finalOpen, err := file.Stat()
	if err != nil || !p.privateRegular(finalOpen, maxBytes) || !sameObservation(opened, finalOpen) {
		return nil, unavailable
	}
	finalPath, err := p.root.Lstat(name)
	if err != nil || !p.privateRegular(finalPath, maxBytes) || !sameObservation(opened, finalPath) {
		return nil, unavailable
	}
	return data, nil
}

func sameObservation(a, b os.FileInfo) bool {
	x, xok := a.Sys().(*syscall.Stat_t)
	y, yok := b.Sys().(*syscall.Stat_t)
	return xok && yok && os.SameFile(a, b) && a.Size() == b.Size() &&
		a.ModTime().Equal(b.ModTime()) && a.Mode() == b.Mode() && x.Ctim == y.Ctim
}
