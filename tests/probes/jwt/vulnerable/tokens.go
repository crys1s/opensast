package main

func f(s string) {
	t, _ := jwt.Parse(s, func(token *jwt.Token) (interface{}, error) {
		return []byte("secret"), nil
	})
	_ = t
}
