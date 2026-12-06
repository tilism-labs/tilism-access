package readagent

import (
	"context"
	"crypto/ed25519"
	"encoding/pem"
	"io"
	"os"
	"testing"

	"golang.org/x/crypto/ssh"
)

const maxTestKey = 16 << 10

func TestMain(m *testing.M) {
	switch {
	case len(os.Args) > 1 && os.Args[1] == "read-agent":
		os.Exit(runTestHolder(os.Args))
	case len(os.Args) == 2 && os.Args[1] == starterArg:
		os.Exit(runTestStarter())
	}
	os.Exit(m.Run())
}

const starterArg = "start-and-exit"

func starterKey() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed([]byte("a seed of the test, 32 bytes...."))
}

func runTestStarter() int {
	exe, err := os.Executable()
	if err != nil {
		return 3
	}
	state, err := os.Getwd()
	if err != nil {
		return 3
	}
	block, err := ssh.MarshalPrivateKey(starterKey(), "")
	if err != nil {
		return 4
	}
	signer, err := ssh.NewSignerFromKey(starterKey())
	if err != nil {
		return 5
	}
	if Start(context.Background(), exe, func(string) string { return "" }, state, signer.PublicKey(), pem.EncodeToMemory(block)) != nil {
		return 6
	}
	return 0
}

func runTestHolder(args []string) int {
	if len(args) != 4 || args[0] != holderName || args[2] != "--socket" || len(os.Environ()) != 0 {
		return 3
	}
	key, l, err := Inherited()
	if err != nil {
		return 4
	}
	raw, err := io.ReadAll(io.LimitReader(key, maxTestKey))
	_ = key.Close()
	if err != nil {
		return 5
	}
	signer, err := ssh.ParsePrivateKey(raw)
	clear(raw)
	if err != nil {
		return 6
	}
	if Serve(context.Background(), l, signer, args[3]) != nil {
		return 7
	}
	return 0
}

func marshalKey(t *testing.T, priv ed25519.PrivateKey) []byte {
	t.Helper()
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(block)
}
