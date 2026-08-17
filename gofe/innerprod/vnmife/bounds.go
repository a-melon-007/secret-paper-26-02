package vnmife

import (
	"errors"
	"math/big"
)

// MaxResultAbsBound computes an upper bound on the absolute value of the
// final FE result (sum of inner products plus noise).
//
// Bound reasoning:
//  |<x_i, y_i>| <= VecLen * BoundX * BoundY
//  |sum_i <x_i, y_i>| <= NumClients * VecLen * BoundX * BoundY
//  |noise| <= BoundN
//  => |result| <= NumClients * VecLen * BoundX * BoundY + BoundN
func MaxResultAbsBound(params *Params) (*big.Int, error) {
	if params == nil || params.BoundX == nil || params.BoundY == nil || params.BoundN == nil {
		return nil, errors.New("params or bounds not set")
	}

	n := big.NewInt(int64(params.NumClients))
	m := big.NewInt(int64(params.VecLen))

	bound := new(big.Int).Mul(params.BoundX, params.BoundY)
	bound.Mul(bound, n)
	bound.Mul(bound, m)
	bound.Add(bound, params.BoundN)

	return bound, nil
}

// CheckResultBoundAgainstCommitGroup verifies that the computed result bound
// safely fits into the commitment group order. To ensure a unique embedding
// into the scalar field, we require:
//   bound < Order / 2
func CheckResultBoundAgainstCommitGroup(params *Params) error {
	if params == nil || params.CommitParams == nil || params.CommitParams.Order == nil {
		return errors.New("commitment params/order not set")
	}

	bound, err := MaxResultAbsBound(params)
	if err != nil {
		return err
	}

	halfOrder := new(big.Int).Div(params.CommitParams.Order, big.NewInt(2))
	if bound.Cmp(halfOrder) >= 0 {
		return errors.New("result bound exceeds commitment group capacity")
	}
	return nil
}
