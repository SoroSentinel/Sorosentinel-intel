package snapshot

import (
	"os"
	"path/filepath"
	"runtime"
)

// WriteFileAtomic writes dir/name through a temporary file in the same
// directory: it writes and syncs the temporary file, renames it over the
// destination, then syncs the directory. A reader that opens dir/name, such as
// intel-api or scripts/publish-snapshot.sh, sees either the previous complete
// file or the new complete file, never a truncated one. The temporary file is
// removed when any step fails, so a failed write leaves the destination as it
// was and no stray file behind.
func WriteFileAtomic(dir, name string, body []byte) (err error) {
	tmp, err := os.CreateTemp(dir, "."+name+".tmp-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()
	if _, err = tmp.Write(body); err != nil {
		return err
	}
	if err = tmp.Chmod(0o644); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp.Name(), filepath.Join(dir, name)); err != nil {
		return err
	}
	// Windows cannot open a directory to sync it; every other platform can, and
	// the rename above is already atomic there.
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
