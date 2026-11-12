class A {
  String make(User u) {
    return Jwts.builder().claim("password", u.pw).signWith(Keys.hmacShaKeyFor("0123456789abcdef0123456789abcdef".getBytes())).compact();
  }
  @Value("${jwt.secret:changeme-in-prod}") String secret;
}
