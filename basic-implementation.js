import express from "express";
import crypto from "node:crypto";

const app = express();
app.use(express.json());

const OTP_TTL_MS = 60 * 1000;
const otpStore = new Map();


app.post("/otp/generate", async(req, res) => {
    const { identifier } = req.body ?? {};

    if(!identifier) {
        return res.status(400).send("Required phone-number, email as identifier");
    }

    const otp = crypto.randomInt(100000, 999999).toString();
    const expiresAt = Date.now() + OTP_TTL_MS;

    otpStore.set(identifier, {otp, expiresAt});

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

    const record = otpStore.get(identifier);
    if (!record) {
      return res.status(400).send("No OTP found or already expired");
    }

    if(Date.now() > record.expiresAt) {
        return res.status(400).send("OTP is already expired...");
    }

    const submittedOTP = String(otp);
    const isMatch = submittedOTP.length === record.otp.length && crypto.timingSafeEqual(Buffer.from(submittedOTP), Buffer.from(record.otp)); 

    if(!isMatch) {
        return res.status(400).send("OTP is invalid...");
    };

    otpStore.delete(identifier);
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
    const now = Date.now();
    for(const [key, value] in otpStore.entries()) {
        if(now > value.expiresAt) otpStore.delete(key);
    }
}, 30000);

app.listen(3000, () => {
    console.log("Running server on http://localhost:3000");
})