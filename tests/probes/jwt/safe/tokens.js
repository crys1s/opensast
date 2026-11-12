const jwt = require("jsonwebtoken");
function issue(user) { return jwt.sign({ sub: user.id }, process.env.JWT_SECRET, { expiresIn: "15m" }); }
function check(t) { return jwt.verify(t, publicKey, { algorithms: ["RS256"], audience: "api" }); }
