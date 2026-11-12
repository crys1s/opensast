class A {
  String make(User u, SecretKey key) {
    return Jwts.builder().claim("sub", u.id).signWith(key).compact();
  }
  @Value("${jwt.secret}") String secret;
}
