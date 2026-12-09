const fs = require("node:fs");
const crypto = require("node:crypto");

const sourceHeader = Buffer.from("BENFU-SOURCE-v1\0", "ascii");
const artifactHeader = Buffer.from("BENFU-OUTPUT-v1\0", "ascii");
const nonceLength = 12;
const tagLength = 16;
const rsaBytes = 384;
const context = Buffer.from("Benfu iOS Actions artifact v1", "ascii");
const oaep = {
    padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
    oaepHash: "sha256",
    oaepLabel: context
};

function sourceKey(value) {
    if (!/^[0-9a-f]{64}$/.test(value ?? "")) {
        throw new Error("Missing or malformed source key.");
    }
    return Buffer.from(value, "hex");
}

function encrypt(key, header, plaintext) {
    const nonce = crypto.randomBytes(nonceLength);
    const cipher = crypto.createCipheriv("aes-256-gcm", key, nonce);
    cipher.setAAD(header);
    const body = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    return Buffer.concat([header, nonce, cipher.getAuthTag(), body]);
}

function decrypt(key, header, envelope) {
    if (envelope.length <= header.length + nonceLength + tagLength ||
        !envelope.subarray(0, header.length).equals(header)) {
        throw new Error("Invalid encrypted file header.");
    }
    const start = header.length;
    const tag = start + nonceLength;
    const body = tag + tagLength;
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, envelope.subarray(start, tag));
    decipher.setAAD(header);
    decipher.setAuthTag(envelope.subarray(tag, body));
    return Buffer.concat([decipher.update(envelope.subarray(body)), decipher.final()]);
}

function withKey(key, operation) {
    try { return operation(key); }
    finally { key.fill(0); }
}

function save(filename, contents) {
    fs.writeFileSync(filename, contents, { flag: "wx", mode: 0o600 });
}

function checkedPublicKey(filename) {
    const key = crypto.createPublicKey(fs.readFileSync(filename));
    if (key.asymmetricKeyType !== "rsa" || key.asymmetricKeyDetails.modulusLength !== rsaBytes * 8) {
        throw new Error("Expected a 3072-bit RSA recipient.");
    }
    return key;
}

function main(command, args) {
    const [input, output, keyFile] = args;
    if (command === "keygen" && args.length === 1) {
        const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
            modulusLength: rsaBytes * 8,
            publicKeyEncoding: { type: "spki", format: "pem" },
            privateKeyEncoding: { type: "pkcs8", format: "der" }
        });
        save(input, publicKey);
        const credentials = {
            sourceKey: withKey(crypto.randomBytes(32), key => key.toString("hex")),
            privateKey: withKey(privateKey, key => key.toString("base64"))
        };
        process.stdout.write(JSON.stringify(credentials) + "\n");
        return;
    }
    if ((command === "seal-source" || command === "open-source") && args.length === 2) {
        const inputBytes = fs.readFileSync(input);
        const transform = command === "seal-source" ? encrypt : decrypt;
        save(output, withKey(sourceKey(process.env.SEALED_SOURCE_KEY), key => transform(key, sourceHeader, inputBytes)));
        return;
    }
    if (command === "seal-artifact" && args.length === 3) {
        const recipient = checkedPublicKey(keyFile);
        const inputBytes = fs.readFileSync(input);
        const envelope = withKey(crypto.randomBytes(32), key => {
            const wrapped = crypto.publicEncrypt({ key: recipient, ...oaep }, key);
            return encrypt(key, Buffer.concat([artifactHeader, wrapped]), inputBytes);
        });
        save(output, envelope);
        return;
    }
    if (command === "open-artifact" && args.length === 2) {
        const envelope = fs.readFileSync(input);
        const headerLength = artifactHeader.length + rsaBytes;
        if (envelope.length <= headerLength + nonceLength + tagLength ||
            !envelope.subarray(0, artifactHeader.length).equals(artifactHeader)) {
            throw new Error("Invalid artifact envelope.");
        }
        const keyBytes = Buffer.from(fs.readFileSync(0, "utf8").trim(), "base64");
        const recipient = withKey(keyBytes, key => crypto.createPrivateKey({key, format: "der", type: "pkcs8"}));
        const wrapped = envelope.subarray(artifactHeader.length, headerLength);
        const plaintext = withKey(crypto.privateDecrypt({ key: recipient, ...oaep }, wrapped), key =>
            decrypt(key, envelope.subarray(0, headerLength), envelope)
        );
        save(output, plaintext);
        return;
    }
    throw new Error("Unknown command or argument count.");
}

try {
    main(process.argv[2], process.argv.slice(3));
} catch {
    // Avoid emitting plaintext, keys, and decrypted file paths into Actions logs.
    console.error("Sealed file operation failed.");
    process.exitCode = 1;
}
