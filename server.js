import Database from "better-sqlite3";
import express from "express";
import crypto from "node:crypto";

const app = express();
app.use(express.json());

const OTP_TTL_MS = 60 * 1000;

const db = new Database("otp-database.db");

db.exec(`
  CREATE TABLE IF NOT EXISTS otps (
    identifier TEXT PRIMARY KEY,
    otp TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL
  )
`);

const deleteExpiredStmt = db.prepare("DELETE FROM otps WHERE expires_at <= ?");
const deleteByIdStmt = db.prepare("DELETE FROM otps WHERE identifier = ?");
const selectByIdStmt = db.prepare("SELECT otp, expires_at FROM otps WHERE identifier = ?",);
const upsertOtpStmt = db.prepare(`
  INSERT INTO otps (identifier, otp, expires_at, created_at)
  VALUES (@identifier, @otp, @expiresAt, @createdAt)
  ON CONFLICT(identifier) DO UPDATE SET
    otp = excluded.otp,
    expires_at = excluded.expires_at,
    created_at = excluded.created_at
`);


app.post("/otp/generate", async(req, res) => {
    const { identifier } = req.body ?? {};

    if(!identifier) {
        return res.status(400).send("Required phone-number, email as identifier");
    }

    deleteExpiredStmt.run(Date.now());

    const otp = crypto.randomInt(100000, 999999).toString();
    const expiresAt = Date.now() + OTP_TTL_MS;
    const createdAt = Date.now();

    upsertOtpStmt.run({
        identifier,
        otp,
        expiresAt,
        createdAt
    });

    return res.status(200).json({
        message: "OTP Generated Successfully...",
        identifier,
        otp,
        expiresIn: "60 Seconds"
    });
});


app.post("/otp/verify", async(req, res) => {
    const { identifier, otp } = req.body ?? {};
    if(!(identifier || otp)) {
        return res.status(400).send("Required OTP and Identifier");
    }

    const record = selectByIdStmt.get(String(identifier))
    if (!record) {
      return res.status(400).send("No OTP found or already expired");
    }

    if(Date.now() > record.expiresAt) {
        deleteByIdStmt.run(String(identifier))
        return res.status(400).send("OTP is already expired...");
    }

    const submittedOTP = String(otp);
    const isMatch = submittedOTP.length === record.otp.length && crypto.timingSafeEqual(Buffer.from(submittedOTP), Buffer.from(record.otp)); 

    if(!isMatch) {
        return res.status(400).send("OTP is invalid...");
    };

    deleteByIdStmt.run(String(identifier));
    return res.status(200).send({
        valid: true,
        message: "OTP verified successfully."
    });
});

app.use((err, req, res, next) => {
  if (err instanceof SyntaxError && err.status === 400 && "body" in err) {
    return res.status(400).json({ error: "Invalid JSON payload" });
  }
  next(err);
});

setInterval(() => {
    deleteExpiredStmt.run(Date.now());
}, 30000).unref();

app.listen(3000, () => {
    console.log("Running server on http://localhost:3000");
})