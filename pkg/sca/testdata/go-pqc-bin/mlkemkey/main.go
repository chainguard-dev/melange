// Command mlkemkey prints the ML-KEM-768 encapsulation key of a seed. It
// neither generates a key nor encapsulates.
package main

import (
	"crypto/mlkem"
	"encoding/hex"
	"os"
)

func main() {
	seed, err := hex.DecodeString(os.Args[1])
	if err != nil {
		os.Exit(1)
	}
	dk, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil {
		os.Exit(1)
	}
	os.Stdout.WriteString(hex.EncodeToString(dk.EncapsulationKey().Bytes()) + "\n")
}
