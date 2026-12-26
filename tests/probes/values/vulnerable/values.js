const express = require("express");
const app = express();
app.get("/r", async (req, res) => { res.redirect(req.query.next); });                   // expect: SAST-REDIR-001
app.get("/x", (req, res) => { document.evaluate("//a[" + req.query.q + "]", document); });   // expect: SAST-XPATH-001
app.get("/u", (req, res) => { res.redirect(new URL(req.query.to, "https://app.example").toString()); });    // expect: SAST-REDIR-001
function change() { window.location.assign(window.location.hash.slice(1)); }            // expect: SAST-REDIR-001
