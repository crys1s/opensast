const express = require("express");
const rateLimit = require("express-rate-limit");
const { requireAuth, requireAdmin } = require("./auth");
const Order = require("./models/order");
const app = express();
const loginLimiter = rateLimit({ windowMs: 60000, max: 5 });

app.get("/profile", requireAuth, (req, res) => res.json(req.user));
app.post("/login", loginLimiter, (req, res) => { res.json(login(req.body.user, req.body.password)); });
app.post("/orders", requireAuth, (req, res) => { Order.create({ item: req.body.item }); res.sendStatus(201); });
app.get("/orders/:id", requireAuth, async (req, res) => {
  res.json(await Order.findOne({ _id: req.params.id, owner: req.user.id }));
});
app.get("/admin/users", requireAuth, requireAdmin, async (req, res) => { res.json(await User.find({})); });
app.get("/items/:id", requireAuth, (req, res) => res.json({}));
app.delete("/items/:id", requireAuth, (req, res) => { Item.deleteOne({ _id: req.params.id, owner: req.user.id }); res.sendStatus(204); });
app.get("/health", (req, res) => res.send("ok"));
module.exports = app;
