class B {
  void M(IConfiguration cfg) {
    var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(cfg["Jwt:Key"]!));
    var d = new SecurityTokenDescriptor { Expires = DateTime.UtcNow.AddMinutes(15), Subject = new ClaimsIdentity(new[] { new Claim("sub", id) }) };
    var p = new TokenValidationParameters { ValidateAudience = true, ValidAudience = "api", ClockSkew = TimeSpan.FromSeconds(30) };
  }
}
