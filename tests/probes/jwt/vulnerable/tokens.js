const jwt = require("jsonwebtoken");
const SECRET = process.env.JWT_SECRET || "devsecret";
function issue(user) {
  return jwt.sign({ id: user.id, password: user.password }, "s3cr3t", { expiresIn: "365d" });
}
function check(t) { return jwt.verify(t, publicKey); }
function check2(t) { return jwt.verify(t, key, { algorithms: ["HS256", "RS256"] }); }
passport.use(new OAuth2Strategy({ clientID: id, state: false, pkce: false }, cb));
const cfg = { redirect_uris: ["https://*.example.com/cb"] };
