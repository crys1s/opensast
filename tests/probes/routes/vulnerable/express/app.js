const express = require("express");
const { requireAuth } = require("./auth");
const Order = require("./models/order");
const app = express();

app.get("/profile", requireAuth, (req, res) => res.json(req.user));
app.post("/login", (req, res) => { res.json(login(req.body.user, req.body.password)); });
app.post("/orders", (req, res) => { Order.create({ item: req.body.item }); res.sendStatus(201); });
app.get("/orders/:id", requireAuth, async (req, res) => { res.json(await Order.findById(req.params.id)); });
app.get("/admin/users", requireAuth, async (req, res) => { res.json(await User.find({})); });
app.get("/items/:id", requireAuth, (req, res) => res.json({}));
app.delete("/items/:id", (req, res) => { Item.deleteOne({ _id: req.params.id }); res.sendStatus(204); });
module.exports = app;
app.post("/account/email", requireAuth, async (req, res) => {
  const user = await User.findByPk(req.body.userId);
  user.email = req.body.email;
  await user.save();
  res.sendStatus(204);
});
