const express = require("express");
const jwt = require("jsonwebtoken");

const { users } = require("./users");
const { rsaPrivateKey, rsaPublicKey } = require("./keys");

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const rsaPublicKeyAsHmacSecret = rsaPublicKey.replace(/-----[^-]+-----|\n/g, "");

function getBearerToken(req) {
  const auth = req.headers.authorization;

  if (!auth) {
    return { error: "Missing Authorization header", token: null };
  }

  const [scheme, token] = auth.split(" ");

  if (scheme !== "Bearer" || !token) {
    return { error: "Malformed Authorization header", token: null };
  }

  return { error: null, token };
}

app.get("/token/hs", (_req, res) => {
  const user = users[0];

  const token = jwt.sign(
    { sub: user.id, username: user.username, role: user.role, iss: "demo-hs" },
    rsaPublicKeyAsHmacSecret,
    { algorithm: "HS256", expiresIn: "1h" }
  );

  res.status(200).json({ token });
});

app.get("/token/rs", (_req, res) => {
  const user = users[0];

  const token = jwt.sign(
    { sub: user.id, username: user.username, role: user.role, iss: "demo-rs" },
    rsaPrivateKey,
    { algorithm: "RS256", expiresIn: "1h" }
  );

  res.status(200).json({ token });
});

app.get("/profile", (req, res) => {
  const { error, token } = getBearerToken(req);

  if (error) {
    return res.status(400).json({ error });
  }

  try {
    const decoded = jwt.decode(token, { complete: true });

    if (!decoded || !decoded.header || !decoded.header.alg) {
      return res.status(400).json({ error: "Invalid JWT format" });
    }

    const suppliedAlg = decoded.header.alg;

    // Vulnerability 1: accepting alg=none without signature verification.
    if (suppliedAlg === "none") {
      return res.status(200).json({
        vulnerable: true,
        reason: "Accepted unsigned token because alg=none was trusted",
        payload: decoded.payload,
      });
    }

    // Vulnerability 2: key confusion by using RSA public key as HMAC secret.
    const keyToUse = suppliedAlg.startsWith("HS")
      ? rsaPublicKeyAsHmacSecret
      : rsaPublicKey;

    const payload = jwt.verify(token, keyToUse, {
      algorithms: [suppliedAlg],
    });

    return res.status(200).json({ vulnerable: true, payload });
  } catch (_err) {
    return res.status(401).json({ error: "Unauthorized" });
  }
});

app.listen(PORT, () => {
  console.log(`Vulnerable API listening on http://localhost:${PORT}`);
});
