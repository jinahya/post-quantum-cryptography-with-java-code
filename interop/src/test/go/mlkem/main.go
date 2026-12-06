// ML-KEM-768 with Go's crypto/mlkem (Go 1.24 or later): go run main.go <command> <dir>
//
//	keygen  writes public.raw (encapsulation key, 1184 bytes) and seed.raw (decapsulation key seed, 64 bytes)
//	encap   reads public.raw; writes ciphertext and secret
//	decap   reads seed.raw and ciphertext; writes secret
//
// crypto/x509 has no ML-KEM; keys travel as raw bytes.
package main

import (
	"crypto/mlkem"
	"fmt"
	"os"
	"path/filepath"
)

func main() {
	command, dir := os.Args[1], os.Args[2]
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, name))
		check(err)
		return b
	}
	write := func(name string, b []byte) { check(os.WriteFile(filepath.Join(dir, name), b, 0o600)) }

	switch command {
	case "keygen":
		dk, err := mlkem.GenerateKey768()
		check(err)
		write("public.raw", dk.EncapsulationKey().Bytes())
		write("seed.raw", dk.Bytes())
	case "encap":
		ek, err := mlkem.NewEncapsulationKey768(read("public.raw"))
		check(err)
		secret, ciphertext := ek.Encapsulate()
		write("ciphertext", ciphertext)
		write("secret", secret)
	case "decap":
		dk, err := mlkem.NewDecapsulationKey768(read("seed.raw"))
		check(err)
		secret, err := dk.Decapsulate(read("ciphertext"))
		check(err)
		write("secret", secret)
	default:
		fmt.Fprintln(os.Stderr, "unknown command:", command)
		os.Exit(2)
	}
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
