import express from "express";
import { createPool } from "mysql2";
const app = express();
app.get("/u", (req, res) => {
  const db = createPool({ host: "db" });
  db.execute("SELECT * FROM users WHERE id = " + req.query.id, (e, r) => res.json(r)); // expect: SAST-SQLI-001
});
