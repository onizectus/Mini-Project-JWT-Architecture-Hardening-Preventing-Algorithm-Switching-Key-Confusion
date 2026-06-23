const express = require("express");
const jwt = require("jsonwebtoken");

const { hsSecret, rsaPrivateKey, rsaPublicKey } = require("./keys");
const { users } = require("./users");

const app = express();
const PORT = Number(process.env.PORT) || 3001;

const verifierConfigByIssuer = {
  "demo-hs": { algorithm: "HS256", key: hsSecret },
  "demo-rs": { algorithm: "RS256", key: rsaPublicKey },
};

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

function verifyWithServerConfig(token) {
  const decoded = jwt.decode(token, { complete: true });

  if (!decoded || !decoded.header || !decoded.payload) {
    return { error: "Invalid JWT format", status: 400 };
  }

  const issuer = decoded.payload.iss;
  const verifier = verifierConfigByIssuer[issuer];

  if (!issuer || !verifier) {
    return { error: "Unauthorized", status: 401 };
  }

  if (decoded.header.alg === "none") {
    return { error: "Unauthorized", status: 401 };
  }

  if (decoded.header.alg !== verifier.algorithm) {
    return { error: "Unauthorized", status: 401 };
  }

  try {
    const payload = jwt.verify(token, verifier.key, {
      algorithms: [verifier.algorithm],
    });

    return { payload, status: 200 };
  } catch (_err) {
    return { error: "Unauthorized", status: 401 };
  }
}

app.get("/token/hs", (_req, res) => {
  const user = users[0];

  const token = jwt.sign(
    { sub: user.id, username: user.username, role: user.role, iss: "demo-hs" },
    hsSecret,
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

  const result = verifyWithServerConfig(token);

  if (result.error) {
    return res.status(result.status).json({ error: result.error });
  }

  return res.status(200).json({ payload: result.payload });
});

app.listen(PORT, () => {
  console.log(`Secure API listening on http://localhost:${PORT}`);
});
