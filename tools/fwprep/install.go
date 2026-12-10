package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/blacktop/go-plist"
)

// The IPSW's members the app downloads (FirmwareDownload.java).
const (
	systemImage  = "043-19442-102.dmg.aea"
	cryptexImage = "043-19195-102.dmg.aea"
	deviceTree   = "DeviceTree.d27ap.im4p"
)

// install makes a root ikernel boots out of the downloaded members, in `root`, which must
// not exist yet or be what an interrupted install left (it is started over).
func install(args []string) error {
	fl := flag.NewFlagSet("install", flag.ExitOnError)
	firmware := fl.String("firmware", "", "directory of the downloaded members")
	root := fl.String("root", "", "the root to make")
	ikernel := fl.String("ikernel", "", "ikernel, which runs the firmware's newfs_apfs for the disk")
	keepFlag := fl.Bool("keep", false, "keep the images afterwards")
	fl.Parse(args)
	if *firmware == "" || *root == "" || *ikernel == "" {
		usage()
	}
	// Read once: the app passes -keep so that a failed attempt keeps the images it
	// downloaded; without it a step's image goes when that step is done (less peak disk).
	keep := *keepFlag
	img := func(name string) string { return filepath.Join(*firmware, name) }
	if err := os.RemoveAll(*root); err != nil {
		return err
	}

	stopHeartbeat := startHeartbeat(3 * time.Second)
	defer stopHeartbeat()

	// The System volume, with what restore leaves of the Data volume under private/var.
	step("system")
	im, err := openImage(img(systemImage))
	if err != nil {
		return err
	}
	// The volume's root has a .file (a placeholder of the APFS driver's) no root has.
	err = extract(im, "", *root, func(rel string) bool { return rel == ".file" }, progressBytes)
	closeErr := im.Close()
	if err != nil {
		return fmt.Errorf("system volume: %w", err)
	}
	if closeErr != nil {
		return fmt.Errorf("close system volume: %w", closeErr)
	}
	// Keep the peak disk use down: the compressed image is no longer needed once it has
	// been extracted. If a later step fails, the next install can download it again.
	if !keep {
		if err := os.Remove(img(systemImage)); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove extracted system image: %w", err)
		}
	}

	// The OS cryptex, where the System volume's System/Cryptexes/OS points.
	step("cryptex")
	im, err = openImage(img(cryptexImage))
	if err != nil {
		return err
	}
	err = extract(im, "", filepath.Join(*root, "private/preboot/Cryptexes/OS"), nil, progressBytes)
	closeErr = im.Close()
	if err != nil {
		return fmt.Errorf("OS cryptex: %w", err)
	}
	if closeErr != nil {
		return fmt.Errorf("close OS cryptex: %w", closeErr)
	}
	if !keep {
		if err := os.Remove(img(cryptexImage)); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove extracted OS cryptex: %w", err)
		}
	}

	step("cache")
	// The cache prepares its files one by one, and each is a big one: report how many are
	// done, and how many there are, rather than a fraction the app would have to guess.
	if err := prepareCache(filepath.Join(*root, "private/preboot/Cryptexes/OS/System/Library/Caches/com.apple.dyld"),
		func(done, total int) { progressLine("progress %d %d", done, total) }); err != nil {
		return fmt.Errorf("shared cache: %w", err)
	}

	step("registry")
	reg := filepath.Join(*root, "System/Library/Caches/idroid/registry.bin")
	if err := os.MkdirAll(filepath.Dir(reg), 0o755); err != nil {
		return err
	}
	if err := makeRegistry(img(deviceTree), reg); err != nil {
		return fmt.Errorf("registry: %w", err)
	}

	step("data")
	// What newfs_apfs said (and ikernel's report of a guest crash in it) goes to this
	// process's stderr, which is files/fwprep.log beside the install's own log: a format
	// that fails says which instruction of newfs_apfs it was, not just that it failed.
	if err := prepareDataLog(*root, *ikernel, false, os.Stderr); err != nil {
		return fmt.Errorf("data volume: %w", err)
	}

	// What scripts/demo.sh marks a root it installed with.
	for _, f := range []string{".system-volume", "private/var/.data-volume"} {
		if err := os.WriteFile(filepath.Join(*root, f), nil, 0o644); err != nil {
			return err
		}
	}
	if !keep {
		for _, name := range []string{systemImage, cryptexImage} {
			os.Remove(img(name))
			os.Remove(img(name) + ".key")
		}
	}
	step("done")
	return nil
}


func writePlist(path string, v any) error {
	b, err := plist.Marshal(v, plist.BinaryFormat)
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}
