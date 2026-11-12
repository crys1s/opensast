class B {
  void M() {
    var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes("super-secret-key-1234567890"));
    var d = new SecurityTokenDescriptor { Expires = DateTime.UtcNow.AddDays(90), Subject = new ClaimsIdentity(new[] { new Claim("password", pw) }) };
    var p = new TokenValidationParameters { ValidateAudience = false, ClockSkew = TimeSpan.FromHours(2) };
    o.UsePkce = false;
  }
}
