// ML-DSA-65 with Go's crypto/mldsa and crypto/x509 (Go 1.27 or later): go run main.go <command> <dir>
//
//	keygen  writes public.der (SPKI) and private.der (PKCS #8, seed-only per RFC 9881)
//	sign    reads private.der and message; writes signature
//	verify  reads public.der, message and signature; exits with 1 unless verified
package main

import (
	"crypto/mldsa"
	"crypto/x509"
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
		sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
		check(err)
		public, err := x509.MarshalPKIXPublicKey(sk.PublicKey())
		check(err)
		private, err := x509.MarshalPKCS8PrivateKey(sk)
		check(err)
		write("public.der", public)
		write("private.der", private)
	case "sign":
		key, err := x509.ParsePKCS8PrivateKey(read("private.der"))
		check(err)
		sk, ok := key.(*mldsa.PrivateKey)
		if !ok {
			check(fmt.Errorf("not an ML-DSA private key: %T", key))
		}
		signature, err := sk.Sign(nil, read("message"), nil)
		check(err)
		write("signature", signature)
	case "verify":
		key, err := x509.ParsePKIXPublicKey(read("public.der"))
		check(err)
		pk, ok := key.(*mldsa.PublicKey)
		if !ok {
			check(fmt.Errorf("not an ML-DSA public key: %T", key))
		}
		if err := mldsa.Verify(pk, read("message"), read("signature"), nil); err != nil {
			fmt.Println("not verified:", err)
			os.Exit(1)
		}
		fmt.Println("verified")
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
