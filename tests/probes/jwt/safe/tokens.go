package main

func f(s string) {
	t, _ := jwt.Parse(s, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, errUnexpected
		}
		return []byte(os.Getenv("JWT_SECRET")), nil
	})
	_ = t
}
