package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	var err error
	switch os.Args[1] {
	case "setup":
		err = runSetup(os.Args[2:])
	case "encrypt":
		err = runEncrypt(os.Args[2:])
	case "derive-key":
		err = runDeriveKey(os.Args[2:])
	case "derive-authority":
		err = runDeriveAuthority(os.Args[2:])
	case "decrypt":
		err = runDecrypt(os.Args[2:])
	case "aggregate":
		err = runAggregate(os.Args[2:])
	case "query-digest":
		err = runQueryDigest(os.Args[2:])
	case "sign":
		err = runSign(os.Args[2:])
	case "verify":
		err = runVerify(os.Args[2:])
	case "-h", "--help", "help":
		printUsage()
		return
	default:
		err = fmt.Errorf("unknown subcommand %q", os.Args[1])
	}

	if err != nil {
		exitf("%v", err)
	}
}
