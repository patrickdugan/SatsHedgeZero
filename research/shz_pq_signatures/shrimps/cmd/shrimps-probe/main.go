// shrimps-probe exercises the pinned SHRIMPS backend with synthetic devices.
package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"time"

	lab "github.com/patrickdugan/SatsHedgeZero/research/shz_pq_signatures/shrimps"
)

const maxJSON = 2*(lab.MaxMessageBytes+lab.FallbackSignatureBytes) + 2048
const verifyRepetitions = 128

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	switch {
	case len(args) == 1 && args[0] == "verify":
		return verify()
	case len(args) == 2 && args[0] == "fixture":
		return fixture(args[1])
	case len(args) == 3 && args[0] == "bench":
		count, err := strconv.Atoi(args[2])
		if err != nil || count < 1 {
			return errors.New("expected a positive sample count")
		}
		return benchmark(args[1], count)
	default:
		return errors.New("usage: shrimps-probe verify | fixture NEW_DIRECTORY | bench STATE_DIRECTORY SAMPLES")
	}
}

func verify() error {
	var input struct {
		PublicKey string `json:"public_key"`
		Message   string `json:"message"`
		Signature string `json:"signature"`
	}
	decoder := json.NewDecoder(io.LimitReader(os.Stdin, maxJSON))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return errors.New("expected one verifier request")
	}
	public, err := hex.DecodeString(input.PublicKey)
	if err != nil || len(public) != 32 {
		return errors.New("expected a 32-byte SHRIMPS public key")
	}
	message, err := hex.DecodeString(input.Message)
	if err != nil {
		return err
	}
	signature, err := hex.DecodeString(input.Signature)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(lab.Verify([32]byte(public), message, signature))
}

func paths(dir, name string) lab.Replicas {
	return lab.Replicas{
		Primary:   filepath.Join(dir, name+".primary"),
		Secondary: filepath.Join(dir, name+".secondary"),
	}
}

func fixture(dir string) error {
	ctx := context.Background()
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	issuer, seed, err := lab.CreateIssuer(paths(dir, "issuer"))
	if err != nil {
		return err
	}
	defer issuer.Close()
	defer clear(seed[:])
	var devices [2]*lab.Device
	for index := range devices {
		replicas := paths(dir, fmt.Sprintf("synthetic-device-%d", index))
		ticket, err := issuer.Enroll(replicas, true)
		if err != nil {
			return err
		}
		device, err := lab.OpenDevice(ctx, seed, ticket, replicas)
		if err != nil {
			return err
		}
		devices[index] = device
		defer device.Close()
	}
	public := devices[0].PublicKey()
	if devices[1].PublicKey() != public {
		return errors.New("fixture devices derived different public keys")
	}
	response := json.NewEncoder(os.Stdout)
	if err := response.Encode(hex.EncodeToString(public[:])); err != nil {
		return err
	}
	lines := bufio.NewScanner(os.Stdin)
	lines.Buffer(make([]byte, 4096), maxJSON)
	for lines.Scan() {
		var request struct {
			Device  int    `json:"device"`
			Message string `json:"message"`
		}
		if err := json.Unmarshal(lines.Bytes(), &request); err != nil {
			return err
		}
		if request.Device < 0 || request.Device >= len(devices) {
			return errors.New("unknown synthetic device")
		}
		message, err := hex.DecodeString(request.Message)
		if err != nil {
			return err
		}
		body, err := devices[request.Device].Sign(ctx, message)
		if err != nil {
			return err
		}
		if err := response.Encode(hex.EncodeToString(body)); err != nil {
			return err
		}
	}
	return lines.Err()
}

type operation struct {
	Mode   string `json:"mode"`
	Bytes  int    `json:"signature_bytes"`
	Sign   int64  `json:"sign_ns"`
	Verify int64  `json:"verify_ns"`
}

type trial struct {
	Issue      int64       `json:"issuer_and_provision_ns"`
	Open       [2]int64    `json:"device_keygen_ns"`
	Restore    int64       `json:"device_restore_ns"`
	Operations []operation `json:"operations"`
}

func measure(ctx context.Context, d *lab.Device, mode string, message []byte, size int) (operation, error) {
	start := time.Now()
	body, err := d.Sign(ctx, message)
	ns := time.Since(start).Nanoseconds()
	if err != nil {
		return operation{}, err
	}
	if len(body) != size {
		return operation{}, errors.New("wrong SHRIMPS mode in benchmark")
	}
	public := d.PublicKey()
	start = time.Now()
	for range verifyRepetitions {
		if !lab.Verify(public, message, body) {
			return operation{}, errors.New("invalid SHRIMPS benchmark signature")
		}
	}
	verify := time.Since(start).Nanoseconds() / verifyRepetitions
	return operation{Mode: mode, Bytes: size, Sign: ns, Verify: verify}, nil
}

func benchmarkTrial(dir string) (trial, error) {
	var row trial
	ctx := context.Background()
	if err := os.Mkdir(dir, 0o700); err != nil {
		return row, err
	}
	start := time.Now()
	issuer, seed, err := lab.CreateIssuer(paths(dir, "issuer"))
	if err != nil {
		return row, err
	}
	defer issuer.Close()
	defer clear(seed[:])
	devicePaths := [2]lab.Replicas{paths(dir, "a"), paths(dir, "b")}
	var tickets [2]lab.Ticket
	for index := range tickets {
		tickets[index], err = issuer.Enroll(devicePaths[index], true)
		if err != nil {
			return row, err
		}
	}
	row.Issue = time.Since(start).Nanoseconds()
	for index, ticket := range tickets {
		start = time.Now()
		device, err := lab.OpenDevice(ctx, seed, ticket, devicePaths[index])
		if err != nil {
			return row, err
		}
		row.Open[index] = time.Since(start).Nanoseconds()
		op, err := measure(ctx, device, "compact", []byte(fmt.Sprintf("synthetic initial update %d", index)), lab.CompactSignatureBytes)
		if err := errors.Join(err, device.Close()); err != nil {
			return row, err
		}
		row.Operations = append(row.Operations, op)
	}
	start = time.Now()
	device, err := lab.OpenDevice(ctx, seed, tickets[0], devicePaths[0])
	if err != nil {
		return row, err
	}
	row.Restore = time.Since(start).Nanoseconds()
	defer device.Close()
	op, err := measure(ctx, device, "fallback", []byte("synthetic update after device reopen"), lab.FallbackSignatureBytes)
	if err != nil {
		return row, err
	}
	row.Operations = append(row.Operations, op)
	return row, nil
}

func benchmark(dir string, count int) error {
	trials := make([]trial, 0, count)
	for i := 0; i < count; i++ {
		row, err := benchmarkTrial(filepath.Join(dir, strconv.Itoa(i)))
		if err != nil {
			return err
		}
		trials = append(trials, row)
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{
		"backend_revision": "da711b11f03c4af0d610996f89848e9e15770b73",
		"go_version":       runtime.Version(), "goos": runtime.GOOS, "goarch": runtime.GOARCH,
		"max_devices": lab.MaxDevices, "fallback_per_device": lab.FallbackPerDevice,
		"public_key_bytes": 32, "trials": trials,
		"verify_repetitions": verifyRepetitions,
		"timing_scope":       "native CPU, includes synchronization of both reservation files before signing",
	})
}
