package names

import "math/rand"

func Token() int {
	r := rand.New(rand.NewSource(1)) // expect: SAST-CRYPTO-010
	return r.Int()
}
