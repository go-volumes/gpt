//go:build freebsd || netbsd

package gpt

import (
	"bytes"
	"crypto/rand"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// -vm runs the tests against the system's own tools. They need root.
var vmFlag = flag.Bool("vm", false, "test against the system's GPT tools (needs root)")

const (
	mib     = 1 << 20
	oldSize = 256 * mib
	newSize = 512 * mib
)

func needVM(t *testing.T) {
	t.Helper()
	if !*vmFlag {
		t.Skip("needs -vm and root")
	}
}

func run(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	t.Logf("$ %s %s\n%s", name, strings.Join(args, " "), out)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return string(out)
}

func image(t *testing.T) string {
	t.Helper()
	img := filepath.Join(t.TempDir(), "disk.img")
	if err := os.WriteFile(img, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	truncate(t, img, oldSize)
	return img
}

func truncate(t *testing.T, img string, size int64) {
	t.Helper()
	if err := os.Truncate(img, size); err != nil {
		t.Fatal(err)
	}
}

// growImage applies the library to the detached image.
func growImage(t *testing.T, img string, ss, index int) Growth {
	t.Helper()
	f, err := os.OpenFile(img, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	g, err := PlanGrow(f, st.Size(), ss, index, GrowToEnd)
	if err != nil {
		t.Fatal(err)
	}
	if !g.Changed() || g.NewSectors <= g.OldSectors {
		t.Fatalf("plan %+v", g)
	}
	if err := g.Apply(f); err != nil {
		t.Fatal(err)
	}
	again, err := PlanGrow(f, st.Size(), ss, index, g.NewSectors)
	if err != nil || again.Changed() {
		t.Fatalf("second plan %v, %+v", err, again)
	}
	t.Logf("grown: %d -> %d sectors of %d, backup %d -> %d",
		g.OldSectors, g.NewSectors, ss, g.OldBackupLBA, g.NewBackupLBA)
	return g
}

func content(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 4*mib)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// writeFile mounts device and puts want in a file there.
func writeFile(t *testing.T, device string, want []byte) {
	t.Helper()
	mnt := t.TempDir()
	run(t, "mount", device, mnt)
	defer run(t, "umount", mnt)
	if err := os.WriteFile(filepath.Join(mnt, "file"), want, 0o600); err != nil {
		t.Fatal(err)
	}
}

// checkFile mounts device, compares the file and returns the size in KiB.
func checkFile(t *testing.T, device string, want []byte) int {
	t.Helper()
	mnt := t.TempDir()
	run(t, "mount", device, mnt)
	defer run(t, "umount", mnt)
	got, err := os.ReadFile(filepath.Join(mnt, "file"))
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("content changed", err)
	}
	lines := strings.Split(strings.TrimSpace(run(t, "df", "-k", mnt)), "\n")
	kib, err := strconv.Atoi(strings.Fields(lines[len(lines)-1])[1])
	if err != nil {
		t.Fatal(err)
	}
	return kib
}

func fsck(t *testing.T, device string) {
	t.Helper()
	// -n answers no to every question, so a question is a damaged filesystem.
	if out := run(t, "fsck_ffs", "-f", "-n", device); strings.Contains(out, "?") {
		t.Fatalf("%s is not clean", device)
	}
}
