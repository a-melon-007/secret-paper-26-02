/*
 * Copyright (c) 2018 XLAB d.o.o
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package vnmife_test

import (
	"math/big"
	"testing"

	"vn-mife/gofe/innerprod/vnmife"
)

func TestMaxResultAbsBound(t *testing.T) {
	params := &vnmife.Params{
		NumClients: 10,
		VecLen:     5,
		BoundX:     big.NewInt(2),
		BoundY:     big.NewInt(3),
		BoundN:     big.NewInt(7),
	}

	bound, err := vnmife.MaxResultAbsBound(params)
	if err != nil {
		t.Fatalf("bound: %v", err)
	}

	// Expected: 10 * 5 * 2 * 3 + 7 = 307
	want := big.NewInt(307)
	if bound.Cmp(want) != 0 {
		t.Fatalf("unexpected bound: got %v want %v", bound, want)
	}
}

func TestCheckResultBoundAgainstCommitGroup(t *testing.T) {
	params := &vnmife.Params{
		NumClients: 2,
		VecLen:     2,
		BoundX:     big.NewInt(10),
		BoundY:     big.NewInt(10),
		BoundN:     big.NewInt(5),
		CommitParams: &vnmife.CommitParams{
			Order: new(big.Int).Lsh(big.NewInt(1), 252),
		},
	}

	if err := vnmife.CheckResultBoundAgainstCommitGroup(params); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	params.BoundX = new(big.Int).Lsh(big.NewInt(1), 252)
	params.BoundY = new(big.Int).Lsh(big.NewInt(1), 1)

	if err := vnmife.CheckResultBoundAgainstCommitGroup(params); err == nil {
		t.Fatalf("expected bound check to fail")
	}
}
