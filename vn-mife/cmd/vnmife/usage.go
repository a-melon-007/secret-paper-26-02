package main

import (
	"fmt"
	"os"
)

func printUsage() {
	fmt.Fprintf(os.Stderr, "Usage:\n")
	fmt.Fprintf(os.Stderr, "  vnmife setup --authority authority.json --client-id client-1 --client-key-out client-1.json --vec-len 3 --bound-x 10 --bound-y 10\n")
	fmt.Fprintf(os.Stderr, "  vnmife setup --authority authority.json --client-id client-2 --client-key-out client-2.json\n")
	fmt.Fprintf(os.Stderr, "  vnmife encrypt --client-key client-1.json --client-ids '[\"client-1\",\"client-2\"]' --session run-1 --x '[1,2,3]' --out ciphertexts.json --commitments-out commitments.json\n")
	fmt.Fprintf(os.Stderr, "  vnmife derive-key --authority authority.json --client-ids '[\"client-1\",\"client-2\"]' --session run-1 --weights '[[7,8,9],[1,2,3]]' --out functional-key.json\n")
	fmt.Fprintf(os.Stderr, "  vnmife query-digest --query-file query.json\n")
	fmt.Fprintf(os.Stderr, "  vnmife derive-authority --authority authority.json --query-file query.json --out authority-material.json\n")
	fmt.Fprintf(os.Stderr, "  vnmife aggregate --commitments commitments.json --query-file query.json --out aggregator-message.json\n")
	fmt.Fprintf(os.Stderr, "  vnmife sign --role analyst --message-file analyst-message.json --secret-key-file analyst-key.txt\n")
	fmt.Fprintf(os.Stderr, "  vnmife verify --envelope-file envelope.json --query-digest BASE64_DIGEST\n")
	fmt.Fprintf(os.Stderr, "  vnmife decrypt --ciphertexts ciphertexts.json --functional-key functional-key.json --weights '[[7,8,9],[1,2,3]]'\n")
}
