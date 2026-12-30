//go:build darwin || linux

package stats

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	databaseFile = "history.sqlite"
	writerFile   = "writer.lock"
	clearFile    = "clear.lock"
	healthFile   = "health.json"
	pendingFile  = "health.tmp"
)

var errUnsafe = errors.New("unsafe analytics path, ownership or permissions")

// Each component must be a real directory and protected against replacement
// by other users, including directories leading to the store. A sticky shared
// ancestor is safe when both it and its next component have a trusted owner.
func privateDir(path string, create bool) (string, error) {
	if path == "" {
		return "", errors.New("an analytics directory is required")
	}
	dir, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	current := string(filepath.Separator)
	for _, component := range strings.Split(strings.TrimPrefix(dir, current), current) {
		current = filepath.Join(current, component)
		info, err := os.Lstat(current)
		if current == dir && create && errors.Is(err, os.ErrNotExist) {
			if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
				return "", err
			}
			info, err = os.Lstat(current)
		}
		if err != nil {
			return "", err
		}
		uid := info.Sys().(*syscall.Stat_t).Uid
		if !info.IsDir() || (uid != uint32(os.Geteuid()) && uid != 0) {
			return "", fmt.Errorf("%w: %s", errUnsafe, current)
		}
		if err := checkACL(current); err != nil {
			return "", err
		}
		if current == dir {
			if uid != uint32(os.Geteuid()) || info.Mode().Perm() != 0700 {
				return "", fmt.Errorf("%w: %s requires owner and mode 0700", errUnsafe, dir)
			}
		} else if info.Mode().Perm()&0022 != 0 && info.Mode()&os.ModeSticky == 0 {
			return "", fmt.Errorf("%w: writable ancestor %s", errUnsafe, current)
		}
	}
	return dir, nil
}

// Darwin's extended ACL can grant access in addition to POSIX mode bits.
// Check the system's getattrlist(2) extended security attribute, allowing
// deny entries such as the default "everyone deny delete" on home directories.
// On Linux the POSIX ACL mask is already represented by the group mode bits.
func checkACL(path string) error {
	if runtime.GOOS != "darwin" {
		return nil
	}
	const (
		getattrlist        = 220
		noFollow           = 1
		extendedSecurity   = 0x00400000
		returnedAttributes = 0x80000000
		referenceOffset    = 24
		fileSecMagic       = 0x012cc16d
		fileSecSize        = 44
		aceSize            = 24
	)
	name, err := unix.BytePtrFromString(path)
	if err != nil {
		return err
	}
	attrs := struct {
		count, reserved uint16
		common          uint32
		vol, dir, file  uint32
		fork            uint32
	}{count: 5, common: extendedSecurity | returnedAttributes}
	var data [4096]byte
	_, _, errno := unix.Syscall6(getattrlist, uintptr(unsafe.Pointer(name)),
		uintptr(unsafe.Pointer(&attrs)), uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)), noFollow, 0)
	if errno != 0 {
		return fmt.Errorf("check analytics ACL for %s: %w", path, errno)
	}
	u32 := binary.NativeEndian.Uint32
	if u32(data[4:])&extendedSecurity == 0 {
		return nil
	}
	offset := int(int32(u32(data[referenceOffset:]))) + referenceOffset
	length := int(u32(data[referenceOffset+4:]))
	if length == 0 {
		return nil
	}
	if offset < referenceOffset+8 || length < fileSecSize || offset+length > len(data) || u32(data[offset:]) != fileSecMagic {
		return fmt.Errorf("%w: unrecognized ACL on %s", errUnsafe, path)
	}
	count := u32(data[offset+36:])
	if count == ^uint32(0) {
		return nil
	}
	if count > 128 || fileSecSize+int(count)*aceSize > length {
		return fmt.Errorf("%w: unrecognized ACL on %s", errUnsafe, path)
	}
	for i := 0; i < int(count); i++ {
		flags := u32(data[offset+fileSecSize+i*aceSize+16:])
		if flags&0xf == 1 { // KAUTH_ACE_PERMIT
			return fmt.Errorf("%w: access-granting ACL on %s", errUnsafe, path)
		}
	}
	return nil
}

func checkPrivate(info os.FileInfo) error {
	stat := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 {
		return errUnsafe
	}
	return nil
}

func privateFile(path string, flags int) (*os.File, error) {
	f, err := os.OpenFile(path, flags|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil {
		err = checkPrivate(info)
	}
	if err == nil {
		err = checkACL(path)
	}
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%w: %s", err, path)
	}
	return f, nil
}

func checkFiles(dir string) error {
	for _, name := range []string{databaseFile, databaseFile + "-journal", databaseFile + "-wal", databaseFile + "-shm", writerFile, clearFile, healthFile, pendingFile} {
		info, err := os.Lstat(filepath.Join(dir, name))
		switch {
		case errors.Is(err, os.ErrNotExist):
			continue
		case err != nil:
			return err
		case checkPrivate(info) != nil:
			return fmt.Errorf("%w: %s", errUnsafe, name)
		case name == databaseFile+"-wal" || name == databaseFile+"-shm":
			return errors.New("unexpected SQLite WAL files in analytics directory")
		default:
			if err := checkACL(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}

// Lock files are never unlinked. Process exit releases the kernel locks.
func tryLock(dir, name string, create bool) (*os.File, bool, error) {
	flags := os.O_RDONLY
	if create {
		flags = os.O_RDWR | os.O_CREATE
	}
	f, err := privateFile(filepath.Join(dir, name), flags)
	if !create && errors.Is(err, os.ErrNotExist) {
		return nil, true, nil
	}
	if err != nil {
		return nil, false, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return f, true, nil
}
