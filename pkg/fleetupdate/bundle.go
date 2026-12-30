package fleetupdate

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"debug/elf"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	// DefaultStagingRoot holds private 0700 staging directories during updates.
	DefaultStagingRoot = "/var/lib/ctunnel/fleet-update"

	// StreamChunkSize is the fixed buffer size used for streaming archive I/O.
	StreamChunkSize = 32 << 10

	// MaxCompressedSize caps uploaded, downloaded, and streamed .tar.gz bundles.
	MaxCompressedSize int64 = 80 << 20

	// MaxDecompressedSize caps total extracted bytes across an entire archive.
	MaxDecompressedSize int64 = 200 << 20

	// MaxArchiveEntries caps total tar entries processed per bundle.
	MaxArchiveEntries = 64

	maxManifestSize = 64 << 10
	maxSigSize      = 1 << 10

	modeSpecialBits = 0o4000 | 0o2000 | 0o1000
)

// ReleasePublicKey is an optional forward-compatible Ed25519 verification hook.
// When set to a valid 32-byte public key, every bundle MUST include a valid
// SHA256SUMS.sig signature over the exact bytes of SHA256SUMS.
var ReleasePublicKey ed25519.PublicKey

var (
	// ErrArchiveTooLarge is returned when compressed or decompressed size exceeds limits.
	ErrArchiveTooLarge = errors.New("archive exceeds size limit")
	// ErrInvalidBundle is returned when archive contents fail safety or manifest checks.
	ErrInvalidBundle = errors.New("invalid release bundle")
)

var allowedUnits = []string{
	"ctunnel@.service",
	"ctunnel-engine@.service",
	"ctunnel-panel.service",
	"ctunnel-agent.service",
	"ctunnel-proxy.service",
	"ctunnel-watchdog@.service",
}

var coreRequiredUnits = []string{
	"ctunnel@.service",
	"ctunnel-engine@.service",
	"ctunnel-panel.service",
	"ctunnel-agent.service",
}

var allowedBundleFiles = map[string]bool{
	"ctunnel-linux-amd64":        true,
	"ctunnel-linux-arm64":        true,
	"ctunnel-linux-armv7":        true,
	"ctunnel-engine-linux-amd64": true,
	"ctunnel-engine-linux-arm64": true,
	"ctunnel-engine-linux-armv7": true,
	"ctunnel-kernel.sh":          true,
	"ctunnel@.service":           true,
	"ctunnel-engine@.service":    true,
	"ctunnel-panel.service":      true,
	"ctunnel-agent.service":      true,
	"ctunnel-proxy.service":      true,
	"ctunnel-watchdog@.service":  true,
	"install.sh":                 true,
	"SHA256SUMS":                 true,
	"SHA256SUMS.sig":             true,
	"OFFLINE.txt":                true,
	"LICENSE":                    true,
	"NOTICE":                     true,
}

// VerifiedBundle holds paths to verified files inside a private 0700 staging dir.
type VerifiedBundle struct {
	Dir          string
	Arch         string
	MainBinary   string
	EngineBinary string
	KernelScript string
	Units        map[string]string // unit filename -> staged path
	FoundArches  []string
}

// NormalizeArch converts Go/uname architecture identifiers to C-Tunnel release names.
func NormalizeArch(arch string) string {
	switch strings.ToLower(strings.TrimSpace(arch)) {
	case "amd64", "x86_64":
		return "amd64"
	case "arm64", "aarch64":
		return "arm64"
	case "armv7", "armv7l", "armv8l", "armhf", "arm":
		return "armv7"
	default:
		return strings.ToLower(strings.TrimSpace(arch))
	}
}

func expectedELF(arch string) (elf.Machine, elf.Class, bool) {
	switch NormalizeArch(arch) {
	case "amd64":
		return elf.EM_X86_64, elf.ELFCLASS64, true
	case "arm64":
		return elf.EM_AARCH64, elf.ELFCLASS64, true
	case "armv7":
		return elf.EM_ARM, elf.ELFCLASS32, true
	default:
		return 0, 0, false
	}
}

func elfArchName(machine elf.Machine, class elf.Class) string {
	switch {
	case machine == elf.EM_X86_64 && class == elf.ELFCLASS64:
		return "amd64"
	case machine == elf.EM_AARCH64 && class == elf.ELFCLASS64:
		return "arm64"
	case machine == elf.EM_ARM && class == elf.ELFCLASS32:
		return "armv7"
	default:
		return fmt.Sprintf("%s/%s", machine.String(), class.String())
	}
}

func sanitizeArchiveName(raw string, typeflag byte) (name string, isDir bool, err error) {
	if raw == "" || strings.ContainsRune(raw, 0) || strings.Contains(raw, `\`) {
		return "", false, fmt.Errorf("%w: invalid entry path %q", ErrInvalidBundle, raw)
	}
	if strings.HasPrefix(raw, "/") {
		return "", false, fmt.Errorf("%w: absolute path rejected: %q", ErrInvalidBundle, raw)
	}
	trimmed := strings.TrimSuffix(raw, "/")
	if trimmed == "" {
		return "", false, fmt.Errorf("%w: invalid root path %q", ErrInvalidBundle, raw)
	}
	segments := strings.Split(trimmed, "/")
	for _, seg := range segments {
		if seg == "" || seg == ".." {
			return "", false, fmt.Errorf("%w: path traversal rejected: %q", ErrInvalidBundle, raw)
		}
	}
	if typeflag == tar.TypeDir {
		if len(segments) == 1 && (segments[0] == "." || segments[0] == "ctunnel-offline") {
			return segments[0], true, nil
		}
		return "", false, fmt.Errorf("%w: disallowed directory %q", ErrInvalidBundle, raw)
	}
	if typeflag != tar.TypeReg && typeflag != tar.TypeRegA {
		return "", false, fmt.Errorf("%w: disallowed entry type %q for %q", ErrInvalidBundle, string(typeflag), raw)
	}
	switch len(segments) {
	case 1:
		name = segments[0]
	case 2:
		if segments[0] != "." && segments[0] != "ctunnel-offline" {
			return "", false, fmt.Errorf("%w: disallowed prefix directory in %q", ErrInvalidBundle, raw)
		}
		name = segments[1]
	default:
		return "", false, fmt.Errorf("%w: nested path rejected: %q", ErrInvalidBundle, raw)
	}
	if !allowedBundleFiles[name] {
		return "", false, fmt.Errorf("%w: disallowed filename %q", ErrInvalidBundle, name)
	}
	return name, false, nil
}

func openValidatedTarGZ(path string) (*os.File, *gzip.Reader, *tar.Reader, *io.LimitedReader, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, nil, nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, nil, nil, fmt.Errorf("%w: bundle is not a regular file", ErrInvalidBundle)
	}
	if fi.Size() <= 0 || fi.Size() > MaxCompressedSize {
		_ = f.Close()
		return nil, nil, nil, nil, fmt.Errorf("%w: compressed size %d exceeds limit %d", ErrArchiveTooLarge, fi.Size(), MaxCompressedSize)
	}
	gzr, err := gzip.NewReader(io.LimitReader(f, MaxCompressedSize+1))
	if err != nil {
		_ = f.Close()
		return nil, nil, nil, nil, fmt.Errorf("%w: invalid gzip stream: %v", ErrInvalidBundle, err)
	}
	lim := &io.LimitedReader{R: gzr, N: MaxDecompressedSize + 1}
	tr := tar.NewReader(lim)
	return f, gzr, tr, lim, nil
}

func parseSHA256Sums(raw []byte) (map[string]string, error) {
	sums := make(map[string]string)
	for lineNo, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			return nil, fmt.Errorf("%w: malformed SHA256SUMS line %d", ErrInvalidBundle, lineNo+1)
		}
		digest := strings.ToLower(fields[0])
		if len(digest) != 64 {
			return nil, fmt.Errorf("%w: invalid digest length on SHA256SUMS line %d", ErrInvalidBundle, lineNo+1)
		}
		if _, err := hex.DecodeString(digest); err != nil {
			return nil, fmt.Errorf("%w: invalid digest hex on SHA256SUMS line %d", ErrInvalidBundle, lineNo+1)
		}
		name := strings.TrimPrefix(fields[1], "*")
		if name == "" || strings.ContainsAny(name, `/\`) || name == ".." || strings.ContainsRune(name, 0) {
			return nil, fmt.Errorf("%w: invalid filename %q in SHA256SUMS", ErrInvalidBundle, fields[1])
		}
		if _, dup := sums[name]; dup {
			return nil, fmt.Errorf("%w: duplicate entry %q in SHA256SUMS", ErrInvalidBundle, name)
		}
		sums[name] = digest
	}
	if len(sums) == 0 {
		return nil, fmt.Errorf("%w: SHA256SUMS is empty", ErrInvalidBundle)
	}
	return sums, nil
}

func decodeEd25519Sig(raw []byte) ([]byte, error) {
	if len(raw) == ed25519.SignatureSize {
		return raw, nil
	}
	trimmed := strings.TrimSpace(string(raw))
	if len(trimmed) == ed25519.SignatureSize*2 {
		if sig, err := hex.DecodeString(trimmed); err == nil && len(sig) == ed25519.SignatureSize {
			return sig, nil
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
		if sig, err := enc.DecodeString(trimmed); err == nil && len(sig) == ed25519.SignatureSize {
			return sig, nil
		}
	}
	return nil, errors.New("invalid Ed25519 signature encoding")
}

// InspectBundleArches streams through a .tar.gz release bundle without extracting
// files or buffering payloads in memory, returning the sorted list of release
// architectures for which both valid ELF binaries are present.
func InspectBundleArches(bundlePath string) ([]string, error) {
	f, gzr, tr, lim, err := openValidatedTarGZ(bundlePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	defer gzr.Close()

	mainArches := make(map[string]string)
	engineArches := make(map[string]string)
	seen := make(map[string]bool)
	buf := make([]byte, StreamChunkSize)
	var entries int
	var totalBytes int64

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if lim.N == 0 {
				return nil, fmt.Errorf("%w: decompressed size exceeds limit %d", ErrArchiveTooLarge, MaxDecompressedSize)
			}
			return nil, fmt.Errorf("%w: corrupt tar stream: %v", ErrInvalidBundle, err)
		}
		entries++
		if entries > MaxArchiveEntries {
			return nil, fmt.Errorf("%w: too many entries (limit %d)", ErrInvalidBundle, MaxArchiveEntries)
		}
		if hdr.Mode&modeSpecialBits != 0 {
			return nil, fmt.Errorf("%w: special mode bits rejected for %q", ErrInvalidBundle, hdr.Name)
		}
		name, isDir, err := sanitizeArchiveName(hdr.Name, hdr.Typeflag)
		if err != nil {
			return nil, err
		}
		if isDir {
			continue
		}
		if seen[name] {
			return nil, fmt.Errorf("%w: duplicate entry %q", ErrInvalidBundle, name)
		}
		seen[name] = true
		if hdr.Size < 0 || hdr.Size > MaxDecompressedSize || totalBytes+hdr.Size > MaxDecompressedSize {
			return nil, fmt.Errorf("%w: decompressed size exceeds limit %d", ErrArchiveTooLarge, MaxDecompressedSize)
		}

		isMain := strings.HasPrefix(name, "ctunnel-linux-")
		isEngine := strings.HasPrefix(name, "ctunnel-engine-linux-")
		var arch string
		if isMain || isEngine {
			var headerBuf [64]byte
			hn, _ := io.ReadFull(tr, headerBuf[:])
			if hn > 0 {
				totalBytes += int64(hn)
				if ef, eerr := elf.NewFile(bytes.NewReader(headerBuf[:hn])); eerr == nil {
					if ef.Type == elf.ET_EXEC || ef.Type == elf.ET_DYN {
						arch = elfArchName(ef.Machine, ef.Class)
					}
					_ = ef.Close()
				}
			}
		}
		copied, err := io.CopyBuffer(io.Discard, tr, buf)
		if err != nil {
			return nil, fmt.Errorf("%w: failed reading %q: %v", ErrInvalidBundle, name, err)
		}
		totalBytes += copied
		if totalBytes > MaxDecompressedSize || lim.N == 0 {
			return nil, fmt.Errorf("%w: decompressed size exceeds limit %d", ErrArchiveTooLarge, MaxDecompressedSize)
		}
		if isMain && arch != "" {
			mainArches[strings.TrimPrefix(name, "ctunnel-linux-")] = arch
		}
		if isEngine && arch != "" {
			engineArches[strings.TrimPrefix(name, "ctunnel-engine-linux-")] = arch
		}
	}

	foundSet := make(map[string]bool)
	for declared, actual := range mainArches {
		if actual == declared && engineArches[declared] == declared {
			foundSet[actual] = true
		}
	}
	arches := make([]string, 0, len(foundSet))
	for a := range foundSet {
		arches = append(arches, a)
	}
	sort.Strings(arches)
	return arches, nil
}

// ExtractAndVerifyBundle extracts a .tar.gz release bundle into stageDir using
// strict pure-Go sanitization, streaming 32 KiB I/O, SHA256SUMS verification,
// optional Ed25519 signature verification, and ELF architecture checking.
// stageDir is created with 0700 permissions (or must already be empty).
func ExtractAndVerifyBundle(bundlePath, stageDir, targetArch string) (*VerifiedBundle, error) {
	targetArch = NormalizeArch(targetArch)
	wantMachine, wantClass, ok := expectedELF(targetArch)
	if !ok {
		return nil, fmt.Errorf("unsupported target architecture %q", targetArch)
	}
	if err := os.MkdirAll(stageDir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(stageDir, 0o700); err != nil {
		return nil, err
	}

	f, gzr, tr, lim, err := openValidatedTarGZ(bundlePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	defer gzr.Close()

	extractedHashes := make(map[string]string)
	seen := make(map[string]bool)
	var sumsRaw []byte
	var sigRaw []byte
	buf := make([]byte, StreamChunkSize)
	var entries int
	var totalBytes int64

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if lim.N == 0 {
				return nil, fmt.Errorf("%w: decompressed size exceeds limit %d", ErrArchiveTooLarge, MaxDecompressedSize)
			}
			return nil, fmt.Errorf("%w: corrupt tar stream: %v", ErrInvalidBundle, err)
		}
		entries++
		if entries > MaxArchiveEntries {
			return nil, fmt.Errorf("%w: too many entries (limit %d)", ErrInvalidBundle, MaxArchiveEntries)
		}
		if hdr.Mode&modeSpecialBits != 0 {
			return nil, fmt.Errorf("%w: special mode bits rejected for %q", ErrInvalidBundle, hdr.Name)
		}
		name, isDir, err := sanitizeArchiveName(hdr.Name, hdr.Typeflag)
		if err != nil {
			return nil, err
		}
		if isDir {
			continue
		}
		if seen[name] {
			return nil, fmt.Errorf("%w: duplicate entry %q", ErrInvalidBundle, name)
		}
		seen[name] = true
		if hdr.Size < 0 || hdr.Size > MaxDecompressedSize || totalBytes+hdr.Size > MaxDecompressedSize {
			return nil, fmt.Errorf("%w: decompressed size exceeds limit %d", ErrArchiveTooLarge, MaxDecompressedSize)
		}

		if name == "SHA256SUMS" {
			if hdr.Size > maxManifestSize {
				return nil, fmt.Errorf("%w: SHA256SUMS exceeds %d bytes", ErrInvalidBundle, maxManifestSize)
			}
			raw, err := io.ReadAll(io.LimitReader(tr, maxManifestSize+1))
			if err != nil {
				return nil, fmt.Errorf("%w: failed reading SHA256SUMS: %v", ErrInvalidBundle, err)
			}
			if len(raw) > maxManifestSize {
				return nil, fmt.Errorf("%w: SHA256SUMS exceeds %d bytes", ErrInvalidBundle, maxManifestSize)
			}
			totalBytes += int64(len(raw))
			if totalBytes > MaxDecompressedSize || lim.N == 0 {
				return nil, fmt.Errorf("%w: decompressed size exceeds limit %d", ErrArchiveTooLarge, MaxDecompressedSize)
			}
			sumsRaw = raw
			continue
		}
		if name == "SHA256SUMS.sig" {
			if hdr.Size > maxSigSize {
				return nil, fmt.Errorf("%w: SHA256SUMS.sig exceeds %d bytes", ErrInvalidBundle, maxSigSize)
			}
			raw, err := io.ReadAll(io.LimitReader(tr, maxSigSize+1))
			if err != nil {
				return nil, fmt.Errorf("%w: failed reading SHA256SUMS.sig: %v", ErrInvalidBundle, err)
			}
			if len(raw) > maxSigSize {
				return nil, fmt.Errorf("%w: SHA256SUMS.sig exceeds %d bytes", ErrInvalidBundle, maxSigSize)
			}
			totalBytes += int64(len(raw))
			if totalBytes > MaxDecompressedSize || lim.N == 0 {
				return nil, fmt.Errorf("%w: decompressed size exceeds limit %d", ErrArchiveTooLarge, MaxDecompressedSize)
			}
			sigRaw = raw
			continue
		}

		// Never preserve uploaded executable permissions arbitrarily; assign exact safe mode.
		fileMode := os.FileMode(0o600)
		if strings.HasPrefix(name, "ctunnel-linux-") || strings.HasPrefix(name, "ctunnel-engine-linux-") {
			fileMode = 0o700
		}
		dst := filepath.Join(stageDir, name)
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, fileMode)
		if err != nil {
			return nil, err
		}
		hasher := sha256.New()
		copied, copyErr := io.CopyBuffer(out, io.TeeReader(tr, hasher), buf)
		closeErr := out.Close()
		if copyErr != nil {
			return nil, fmt.Errorf("%w: failed extracting %q: %v", ErrInvalidBundle, name, copyErr)
		}
		if closeErr != nil {
			return nil, closeErr
		}
		totalBytes += copied
		if totalBytes > MaxDecompressedSize || lim.N == 0 {
			return nil, fmt.Errorf("%w: decompressed size exceeds limit %d", ErrArchiveTooLarge, MaxDecompressedSize)
		}
		extractedHashes[name] = hex.EncodeToString(hasher.Sum(nil))
	}

	if len(sumsRaw) == 0 {
		return nil, fmt.Errorf("%w: missing SHA256SUMS", ErrInvalidBundle)
	}
	if len(ReleasePublicKey) == ed25519.PublicKeySize {
		if len(sigRaw) == 0 {
			return nil, fmt.Errorf("%w: missing SHA256SUMS.sig required by ReleasePublicKey", ErrInvalidBundle)
		}
		sig, err := decodeEd25519Sig(sigRaw)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidBundle, err)
		}
		if !ed25519.Verify(ReleasePublicKey, sumsRaw, sig) {
			return nil, fmt.Errorf("%w: invalid Ed25519 signature on SHA256SUMS", ErrInvalidBundle)
		}
	}

	expectedSums, err := parseSHA256Sums(sumsRaw)
	if err != nil {
		return nil, err
	}
	for name, gotHex := range extractedHashes {
		wantHex, ok := expectedSums[name]
		if !ok {
			return nil, fmt.Errorf("%w: %q is missing from SHA256SUMS", ErrInvalidBundle, name)
		}
		if subtle.ConstantTimeCompare([]byte(gotHex), []byte(wantHex)) != 1 {
			return nil, fmt.Errorf("%w: SHA-256 mismatch for %q", ErrInvalidBundle, name)
		}
	}

	foundSet := make(map[string]bool)
	for name := range extractedHashes {
		if strings.HasPrefix(name, "ctunnel-linux-") || strings.HasPrefix(name, "ctunnel-engine-linux-") {
			if ef, eerr := elf.Open(filepath.Join(stageDir, name)); eerr == nil {
				if ef.Type == elf.ET_EXEC || ef.Type == elf.ET_DYN {
					foundSet[elfArchName(ef.Machine, ef.Class)] = true
				}
				_ = ef.Close()
			}
		}
	}
	foundArches := make([]string, 0, len(foundSet))
	for a := range foundSet {
		foundArches = append(foundArches, a)
	}
	sort.Strings(foundArches)
	foundDesc := "none"
	if len(foundArches) > 0 {
		foundDesc = strings.Join(foundArches, ",")
	}

	mainName := "ctunnel-linux-" + targetArch
	engineName := "ctunnel-engine-linux-" + targetArch
	if _, ok := extractedHashes[mainName]; !ok {
		return nil, fmt.Errorf("arch mismatch (peer=%s, bundle=%s)", targetArch, foundDesc)
	}
	if _, ok := extractedHashes[engineName]; !ok {
		return nil, fmt.Errorf("arch mismatch (peer=%s, bundle=%s)", targetArch, foundDesc)
	}

	mainPath := filepath.Join(stageDir, mainName)
	enginePath := filepath.Join(stageDir, engineName)
	for _, bin := range []struct {
		name string
		path string
	}{
		{mainName, mainPath},
		{engineName, enginePath},
	} {
		if err := verifyELFTarget(bin.path, bin.name, targetArch, wantMachine, wantClass, foundDesc); err != nil {
			return nil, err
		}
	}

	if _, ok := extractedHashes["ctunnel-kernel.sh"]; !ok {
		return nil, fmt.Errorf("%w: missing ctunnel-kernel.sh", ErrInvalidBundle)
	}
	units := make(map[string]string, len(allowedUnits))
	for _, u := range allowedUnits {
		if _, ok := extractedHashes[u]; ok {
			units[u] = filepath.Join(stageDir, u)
		}
	}
	for _, req := range coreRequiredUnits {
		if _, ok := units[req]; !ok {
			return nil, fmt.Errorf("%w: missing required systemd unit %s", ErrInvalidBundle, req)
		}
	}

	return &VerifiedBundle{
		Dir:          stageDir,
		Arch:         targetArch,
		MainBinary:   mainPath,
		EngineBinary: enginePath,
		KernelScript: filepath.Join(stageDir, "ctunnel-kernel.sh"),
		Units:        units,
		FoundArches:  foundArches,
	}, nil
}

func verifyELFTarget(path, name, targetArch string, wantMachine elf.Machine, wantClass elf.Class, foundDesc string) error {
	ef, err := elf.Open(path)
	if err != nil {
		return fmt.Errorf("%w: %s is not a valid ELF binary: %v", ErrInvalidBundle, name, err)
	}
	defer ef.Close()
	if ef.Type != elf.ET_EXEC && ef.Type != elf.ET_DYN {
		return fmt.Errorf("%w: %s has unsupported ELF type %s", ErrInvalidBundle, name, ef.Type.String())
	}
	if ef.Machine != wantMachine || ef.Class != wantClass {
		actual := elfArchName(ef.Machine, ef.Class)
		if foundDesc == "none" {
			foundDesc = actual
		}
		return fmt.Errorf("arch mismatch (peer=%s, bundle=%s)", targetArch, foundDesc)
	}
	return nil
}

// SweepStaleStaging removes stale job directories older than maxAge under root.
// It is called once at startup with no background timers or polling goroutines.
func SweepStaleStaging(root string, maxAge time.Duration) {
	if root == "" {
		return
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-maxAge)
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		info, err := ent.Info()
		if err != nil {
			continue
		}
		if info.ModTime().Before(cutoff) {
			_ = os.RemoveAll(filepath.Join(root, ent.Name()))
		}
	}
}
