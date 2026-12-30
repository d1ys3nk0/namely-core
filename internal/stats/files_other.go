//go:build !darwin && !linux

package stats

import (
	"errors"
	"os"
)

const (
	databaseFile = "history.sqlite"
	writerFile   = "writer.lock"
	clearFile    = "clear.lock"
	healthFile   = "health.json"
	pendingFile  = "health.tmp"
)

var errUnsupported = errors.New("analytics storage requires Darwin or Linux")

func privateDir(string, bool) (string, error)              { return "", errUnsupported }
func privateFile(string, int) (*os.File, error)            { return nil, errUnsupported }
func checkFiles(string) error                              { return errUnsupported }
func tryLock(string, string, bool) (*os.File, bool, error) { return nil, false, errUnsupported }
