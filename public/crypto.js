const secureCrypto = {

    // === UTILITIES === //
    
    // ArrayBuffer to Base64
    arrayBufferToBase64: function(buffer) {
        const bytes = new Uint8Array(buffer);
        let binary = "";
        for (let i = 0; i < bytes.length; i++) {
            binary += String.fromCharCode(bytes[i]);
        }
        return btoa(binary);
    },
    
    // PEM to ArrayBuffer as required
    pemToArrayBuffer: function(pem) {
        const base64 = pem
            .replace("-----BEGIN PRIVATE KEY-----", "")
            .replace("-----END PRIVATE KEY-----", "")
            .replace(/-----BEGIN PUBLIC KEY-----/, "")
            .replace(/-----END PUBLIC KEY-----/, "")
            .replace(/\s/g, "");

        const binary = atob(base64);
        const buffer = new Uint8Array(binary.length);

        for (let i = 0; i < binary.length; i++) {
            buffer[i] = binary.charCodeAt(i);
        }

        return buffer.buffer;
    },

    // Import PEM formatted public key
    importPublicKey: async function(pem) {
        const keyBuffer = this.pemToArrayBuffer(pem);

        return await window.crypto.subtle.importKey(
            "spki",
            keyBuffer,
            { name: "RSA-OAEP", hash: "SHA-256" },
            true,
            ["encrypt"]
        );
    },

    // Import PEM formatted public key for verification
    importPublicKeyForVerify: async function(pem) {
        const keyBuffer = this.pemToArrayBuffer(pem);

        return await window.crypto.subtle.importKey(
            "spki",
            keyBuffer,
            { name: "RSA-PSS", hash: "SHA-256" },
            true,
            ["verify"]
        );
    },

    // Import PEM formatted private key for decryption
    importPrivateKey: async function(pemKey) {
        const keyBuffer = this.pemToArrayBuffer(pemKey);

        return await window.crypto.subtle.importKey(
            "pkcs8",
            keyBuffer,
            { name: "RSA-OAEP", hash: "SHA-256" },
            false,
            ["decrypt"]
        );
    },

    // Import PEM formatted private key for signing
    importPrivateKeyForSign: async function(pemKey) {
        const keyBuffer = this.pemToArrayBuffer(pemKey);

        return await window.crypto.subtle.importKey(
            "pkcs8",
            keyBuffer,
            { name: "RSA-PSS", hash: "SHA-256" },
            false,
            ["sign"]
        );
    },

    // Export public key to PEM
    exportPublicKey: async function(key) {
        const exported = await window.crypto.subtle.exportKey("spki", key);
        const exportedAsBase64 = this.arrayBufferToBase64(exported);
        const pemExported = "-----BEGIN PUBLIC KEY-----\n" + exportedAsBase64.match(/.{1,64}/g).join("\n") + "\n-----END PUBLIC KEY-----";
        return pemExported;
    },

    // Export private key to PEM
    exportPrivateKey: async function(key) {
        const exported = await window.crypto.subtle.exportKey("pkcs8", key);
        const exportedAsBase64 = this.arrayBufferToBase64(exported);
        const pemExported = "-----BEGIN PRIVATE KEY-----\n" + exportedAsBase64.match(/.{1,64}/g).join("\n") + "\n-----END PRIVATE KEY-----";
        return pemExported;
    },

    // === GENERATION === //
    
    generateRSAKeyPair: async function() {
        return await window.crypto.subtle.generateKey(
            {
                name: "RSA-OAEP",
                modulusLength: 2048,
                publicExponent: new Uint8Array([1, 0, 1]),
                hash: "SHA-256"
            },
            true,
            ["encrypt", "decrypt"]
        );
    },

    generateRSAKeyPairForSigning: async function() {
        return await window.crypto.subtle.generateKey(
            {
                name: "RSA-PSS",
                modulusLength: 2048,
                publicExponent: new Uint8Array([1, 0, 1]),
                hash: "SHA-256"
            },
            true,
            ["sign", "verify"]
        );
    },

    generateAESKey: async function() {
        return await window.crypto.subtle.generateKey(
            { name: "AES-GCM", length: 256 },
            true,
            ["encrypt", "decrypt"]
        );
    },

    // === ENCRYPTION (SENDER) === //
    
    encryptMessageAndFile: async function(message, fileBuffer, receiverPublicKeyPem, senderPrivateKeySignPem) {
        // 1. Generate AES Key and IV
        const aesKey = await this.generateAESKey();
        const iv = window.crypto.getRandomValues(new Uint8Array(12));

        const encoder = new TextEncoder();
        
        // 2. Encrypt Message
        const messageBuffer = encoder.encode(message);
        const encryptedMessage = await window.crypto.subtle.encrypt(
            { name: "AES-GCM", iv: iv },
            aesKey,
            messageBuffer
        );

        // 3. Encrypt File (if exists)
        let encryptedFile = null;
        if (fileBuffer) {
            encryptedFile = await window.crypto.subtle.encrypt(
                { name: "AES-GCM", iv: iv },
                aesKey,
                fileBuffer
            );
        }

        // 4. Encrypt AES Key with Receiver Public Key
        const importedReceiverPubKey = await this.importPublicKey(receiverPublicKeyPem);
        
        // Export raw AES key first to encrypt it
        const rawAesKey = await window.crypto.subtle.exportKey("raw", aesKey);
        const encryptedAesKey = await window.crypto.subtle.encrypt(
            { name: "RSA-OAEP" },
            importedReceiverPubKey,
            rawAesKey
        );

        // 5. Generate SHA-256 Hash and Sign it
        // Hash the combination of iv, encrypted key, message, and file
        let hashDataStr = this.arrayBufferToBase64(iv) + this.arrayBufferToBase64(encryptedAesKey) + this.arrayBufferToBase64(encryptedMessage);
        if (encryptedFile) {
            hashDataStr += this.arrayBufferToBase64(encryptedFile);
        }
        
        const hashDataBuffer = encoder.encode(hashDataStr);
        const hashBuffer = await window.crypto.subtle.digest("SHA-256", hashDataBuffer);
        
        // Sign the hash
        const importedSenderPrivKeyForSign = await this.importPrivateKeyForSign(senderPrivateKeySignPem);
        const signature = await window.crypto.subtle.sign(
            { name: "RSA-PSS", saltLength: 32 },
            importedSenderPrivKeyForSign,
            hashBuffer
        );

        // Return Base64 encoded payload
        return {
            encrypted_message: this.arrayBufferToBase64(encryptedMessage),
            encrypted_file: encryptedFile ? this.arrayBufferToBase64(encryptedFile) : null,
            encrypted_key: this.arrayBufferToBase64(encryptedAesKey),
            iv: this.arrayBufferToBase64(iv),
            signature: this.arrayBufferToBase64(signature)
        };
    },

    // === DECRYPTION (RECEIVER) === //
    
    decryptMessageAndFile: async function(payload, receiverPrivateKeyPem, senderPublicKeyPem) {
        try {
            // 1. Unpack and decode Base64
            // Since our old base64 function was replaced, we inline atob logic for generic buffers here:
            const base64ToBuf = (b64) => {
                const b = atob(b64);
                const arr = new Uint8Array(b.length);
                for(let i=0; i<b.length; i++) arr[i] = b.charCodeAt(i);
                return arr.buffer;
            };

            const encryptedMessageBuf = base64ToBuf(payload.encrypted_message);
            const encryptedFileBuf = payload.encrypted_file ? base64ToBuf(payload.encrypted_file) : null;
            const encryptedAesKeyBuf = base64ToBuf(payload.encrypted_key);
            const ivBuf = base64ToBuf(payload.iv);
            const signatureBuf = base64ToBuf(payload.signature);

            // 2. Hash & Verify tampered data
            const encoder = new TextEncoder();
            
            // Reconstruct data string for hashing exactly as sender computed it
            let hashDataStr = payload.iv + payload.encrypted_key + payload.encrypted_message;
            if (payload.encrypted_file) {
                hashDataStr += payload.encrypted_file;
            }
            const hashDataBuffer = encoder.encode(hashDataStr);
            const hashBuffer = await window.crypto.subtle.digest("SHA-256", hashDataBuffer);

            // Verify signature
            const importedSenderPubKeyForVerify = await this.importPublicKeyForVerify(senderPublicKeyPem);
            const isSignatureValid = await window.crypto.subtle.verify(
                { name: "RSA-PSS", saltLength: 32 },
                importedSenderPubKeyForVerify,
                signatureBuf,
                hashBuffer
            );

            if (!isSignatureValid) {
                return { success: false, error: "Tampering Detected: Message integrity failed (Invalid Signature)" };
            }

            // 3. Decrypt AES Key using Receiver's Private Key
            const importedReceiverPrivKey = await this.importPrivateKey(receiverPrivateKeyPem);
            const rawAesKeyBuf = await window.crypto.subtle.decrypt(
                { name: "RSA-OAEP" },
                importedReceiverPrivKey,
                encryptedAesKeyBuf
            );

            // Import AES key to use
            const aesKey = await window.crypto.subtle.importKey(
                "raw",
                rawAesKeyBuf,
                { name: "AES-GCM" },
                false,
                ["decrypt"]
            );

            // 4. Decrypt Message using AES Key
            const decryptedMessageBuf = await window.crypto.subtle.decrypt(
                { name: "AES-GCM", iv: new Uint8Array(ivBuf) },
                aesKey,
                encryptedMessageBuf
            );

            const decoder = new TextDecoder();
            const originalMessage = decoder.decode(decryptedMessageBuf);

            // 5. Decrypt File Using AES Key
            let originalFileBuf = null;
            if (encryptedFileBuf) {
                originalFileBuf = await window.crypto.subtle.decrypt(
                    { name: "AES-GCM", iv: new Uint8Array(ivBuf) },
                    aesKey,
                    encryptedFileBuf
                );
            }

            return {
                success: true,
                message: originalMessage,
                fileBuffer: originalFileBuf
            };

        } catch (error) {
            console.error("Decryption error details:", error);
            // Catch any unexpected padding or buffer errors as Tampering or Wrong Key
            return { success: false, error: "Decryption Failed: Private Key incorrect or Data corrupted.", details: error.message };
        }
    }
};
