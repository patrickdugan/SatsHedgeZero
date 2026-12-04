package shrimpslab

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func paths(dir, name string) Replicas {
	return Replicas{
		Primary:   filepath.Join(dir, name+".primary"),
		Secondary: filepath.Join(dir, name+".secondary"),
	}
}

func TestInterruptedReservationChild(t *testing.T) {
	dir := os.Getenv("SHZ_SHRIMPS_INTERRUPTION_FIXTURE")
	if dir == "" {
		return
	}
	// This test-only key and journal are never used to sign a message.
	j, err := openJournal(paths(dir, "interrupt"), [32]byte{7}, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := j.write(j.primary, 1); err != nil {
		t.Fatal(err)
	}
	os.Exit(73)
}

func TestJournalRecoversAnInterruptedReservation(t *testing.T) {
	dir := t.TempDir()
	replicas := paths(dir, "interrupt")
	j, err := openJournal(replicas, [32]byte{7}, 1, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := j.close(); err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command(executable, "-test.run=^TestInterruptedReservationChild$")
	child.Env = append(os.Environ(), "SHZ_SHRIMPS_INTERRUPTION_FIXTURE="+dir)
	log, err := child.CombinedOutput()
	var exited *exec.ExitError
	if !errors.As(err, &exited) || exited.ExitCode() != 73 {
		t.Fatalf("expected a process interruption between replica writes: %s (%v)", log, err)
	}
	j, err = openJournal(replicas, [32]byte{7}, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := j.reserve(); !errors.Is(err, ErrBudget) {
		t.Fatalf("interrupted reservation was reissued: %v", err)
	}
	if err := j.close(); err != nil {
		t.Fatal(err)
	}
}

func TestIndependentDevicesSignAndRestore(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	issuerPaths := paths(dir, "issuer")
	aPaths, bPaths, restoredPaths := paths(dir, "a"), paths(dir, "b"), paths(dir, "restored")
	issuer, seed, err := CreateIssuer(issuerPaths)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ResumeIssuer(seed, issuerPaths); !errors.Is(err, ErrStateLocked) {
		t.Fatalf("second issuer opened the live registry: %v", err)
	}
	aTicket, err := issuer.Enroll(aPaths, true)
	if err != nil {
		t.Fatal(err)
	}
	bTicket, err := issuer.Enroll(bPaths, true)
	if err != nil {
		t.Fatal(err)
	}
	if aTicket.Slot == bTicket.Slot {
		t.Fatal("issuer reused a slot")
	}
	if err := issuer.Close(); err != nil {
		t.Fatal(err)
	}
	initialSecondary, err := os.ReadFile(aPaths.Secondary)
	if err != nil {
		t.Fatal(err)
	}
	a, err := OpenDevice(ctx, seed, aTicket, aPaths)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	if _, err := OpenDevice(ctx, seed, aTicket, aPaths); !errors.Is(err, ErrStateLocked) {
		t.Fatalf("duplicate opened the live device: %v", err)
	}
	b, err := OpenDevice(ctx, seed, bTicket, bPaths)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	public := a.PublicKey()
	if b.PublicKey() != public {
		t.Fatal("devices with the same seed have different keys")
	}
	check := func(device *Device, message string, size int) []byte {
		t.Helper()
		msg := []byte(message)
		signature, err := device.Sign(ctx, msg)
		if err != nil || len(signature) != size || !Verify(public, msg, signature) {
			t.Fatalf("sign or verify %q: size %d, wanted %d, error %v", message, len(signature), size, err)
		}
		if Verify(public, []byte("other"), signature) || Verify(public, msg, signature[:len(signature)-1]) {
			t.Fatal("incorrect message or truncated signature verified")
		}
		return signature
	}
	type result struct {
		message   string
		signature []byte
		err       error
	}
	results := make(chan result, 3)
	start := make(chan struct{})
	for note, d := range map[string]*Device{"a first contender": a, "a second contender": a, "b": b} {
		go func() {
			<-start
			signature, err := d.Sign(ctx, []byte(note))
			results <- result{note, signature, err}
		}()
	}
	close(start)
	var aCompact, bCompact result
	aCount := 0
	for range 3 {
		r := <-results
		if r.err != nil || !Verify(public, []byte(r.message), r.signature) {
			t.Fatalf("concurrent signature %q failed: %v", r.message, r.err)
		}
		if r.message == "b" && len(r.signature) == CompactSignatureBytes {
			bCompact = r
		} else if r.message != "b" && len(r.signature) == CompactSignatureBytes {
			aCompact = r
			aCount++
		} else if r.message == "b" || len(r.signature) != FallbackSignatureBytes {
			t.Fatalf("wrong mode for %q: %d bytes", r.message, len(r.signature))
		}
	}
	if aCount != 1 || bCompact.signature == nil {
		t.Fatal("concurrent callers did not use exactly one compact signature per installation")
	}
	sigA, sigB := aCompact.signature, bCompact.signature
	swapped := bytes.Clone(sigA)
	copy(swapped[len(swapped)-16:], sigB[len(sigB)-16:])
	if !bytes.Equal(sigA[len(sigA)-16:], sigB[len(sigB)-16:]) || !Verify(public, []byte(aCompact.message), swapped) {
		t.Fatal("compact signatures under the same public key disagree on the sibling root")
	}
	swapped[len(swapped)-1] ^= 1
	if Verify(public, []byte(aCompact.message), swapped) {
		t.Fatal("a modified sibling root verified")
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Sign(ctx, []byte("closed")); !errors.Is(err, ErrClosed) {
		t.Fatalf("closed device can still sign: %v", err)
	}

	// A single valid prefix rollback cannot restore the compact permission.
	if err := os.WriteFile(aPaths.Secondary, initialSecondary, 0o600); err != nil {
		t.Fatal(err)
	}
	a, err = OpenDevice(ctx, seed, aTicket, aPaths)
	if err != nil {
		t.Fatal(err)
	}
	check(a, "device A after rollback", FallbackSignatureBytes)
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(aPaths.Secondary); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenDevice(ctx, seed, aTicket, aPaths); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing device state was initialized from seed: %v", err)
	}
	issuer, err = ResumeIssuer(seed, issuerPaths)
	if err != nil {
		t.Fatal(err)
	}
	defer issuer.Close()
	fallback, err := issuer.Enroll(restoredPaths, false)
	if err != nil {
		t.Fatal(err)
	}
	if fallback.Slot <= bTicket.Slot {
		t.Fatal("fallback recovery reused a provisioned slot")
	}
	fallback.Compact = true
	if _, err := OpenDevice(ctx, seed, fallback, restoredPaths); !errors.Is(err, ErrStateInvalid) {
		t.Fatalf("modified ticket allowed compact signing: %v", err)
	}
	fallback.Compact = false
	recovered, err := OpenDevice(ctx, seed, fallback, restoredPaths)
	if err != nil {
		t.Fatal(err)
	}
	defer recovered.Close()
	check(recovered, "restored device", FallbackSignatureBytes)

	// Exercise the final reservation directly rather than issuing 1,024 keys.
	if err := issuer.counter.writeBoth(MaxDevices - 1); err != nil {
		t.Fatal(err)
	}
	if _, err := issuer.Enroll(paths(dir, "last"), true); err != nil {
		t.Fatal(err)
	}
	if _, err := issuer.Enroll(paths(dir, "over-budget"), true); !errors.Is(err, ErrBudget) {
		t.Fatalf("issuer failed to enforce the device limit: %v", err)
	}
}
