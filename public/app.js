// app.js - Main Application Logic

const app = {
    currentUser: null,
    currentMessageToDecrypt: null,
    
    // API Base URL
    apiBase: '/api', // Relative path since frontend is served by the same express server

    // Initialize App
    init: function() {
        this.bindEvents();
        this.checkAuth();
    },

    // UI Events Binding
    bindEvents: function() {
        document.getElementById('formRegister').addEventListener('submit', this.handleRegister.bind(this));
        document.getElementById('formLogin').addEventListener('submit', this.handleLogin.bind(this));
        document.getElementById('formCompose').addEventListener('submit', this.handleSendMessage.bind(this));
        
        document.getElementById('btnNavLogout').addEventListener('click', this.logout.bind(this));
        
        // Private Key DropZone
        const dropZone = document.getElementById('keyDropZone');
        const fileInput = document.getElementById('privateKeyFile');
        
        dropZone.addEventListener('dragover', (e) => {
            e.preventDefault();
            dropZone.style.borderColor = 'var(--primary)';
        });
        
        dropZone.addEventListener('dragleave', () => {
            dropZone.style.borderColor = 'rgba(255, 255, 255, 0.2)';
        });
        
        dropZone.addEventListener('drop', (e) => {
            e.preventDefault();
            dropZone.style.borderColor = 'rgba(255, 255, 255, 0.2)';
            if (e.dataTransfer.files.length) {
                fileInput.files = e.dataTransfer.files;
                this.handleKeyFileSelect();
            }
        });
        
        fileInput.addEventListener('change', this.handleKeyFileSelect.bind(this));
    },

    // Router
    navigate: function(viewId) {
        document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
        
        if (viewId === 'dashboard') {
            document.getElementById('viewDashboard').classList.add('active');
            this.showTab('inbox');
        } else if (viewId === 'login') {
            document.getElementById('viewLogin').classList.add('active');
        } else if (viewId === 'register') {
            document.getElementById('viewRegister').classList.add('active');
        }
    },

    // Tabs
    showTab: function(tabId) {
        document.querySelectorAll('.nav-item').forEach(el => el.classList.remove('active'));
        document.getElementById("tab-" + tabId).classList.add('active');
        
        document.getElementById('content-inbox').style.display = 'none';
        document.getElementById('content-compose').style.display = 'none';
        document.getElementById('content-sent').style.display = 'none';
        document.getElementById('content-logs').style.display = 'none';
        document.getElementById('content-read').style.display = 'none';
        
        document.getElementById("content-" + tabId).style.display = 'block';

        // Load data based on tab
        if (tabId === 'inbox') this.loadInbox();
        if (tabId === 'sent') this.loadSent();
        if (tabId === 'logs') this.loadLogs();
        if (tabId === 'compose') this.loadUsersForDropdown();
    },

    // Alerts
    showAlert: function(containerId, message, type) {
        const container = document.getElementById(containerId);
        container.textContent = message;
        container.className = "alert-box " + (type === 'error' ? 'alert-error' : 'alert-success');
        container.style.display = 'block';
        setTimeout(() => container.style.display = 'none', 5000);
    },

    startLoading: function(btnId) {
        document.getElementById(btnId).classList.add('btn-loading');
        document.getElementById(btnId).disabled = true;
    },

    stopLoading: function(btnId) {
        document.getElementById(btnId).classList.remove('btn-loading');
        document.getElementById(btnId).disabled = false;
    },

    // Authentication Checks
    checkAuth: function() {
        const userStr = localStorage.getItem('user');
        if (userStr) {
            this.currentUser = JSON.parse(userStr);
            this.updateNav();
            this.navigate('dashboard');
        } else {
            this.navigate('login');
        }
    },

    updateNav: function() {
        if (this.currentUser) {
            document.getElementById('btnNavLogin').style.display = 'none';
            document.getElementById('btnNavRegister').style.display = 'none';
            document.getElementById('btnNavLogout').style.display = 'inline-flex';
            
            const userInfo = document.getElementById('userInfo');
            userInfo.innerHTML = '<i class="fa-solid fa-user-shield"></i> ' + this.currentUser.name + ' (' + this.currentUser.role + ')';
            userInfo.style.display = 'block';
        } else {
            document.getElementById('btnNavLogin').style.display = 'inline-flex';
            document.getElementById('btnNavRegister').style.display = 'inline-flex';
            document.getElementById('btnNavLogout').style.display = 'none';
            document.getElementById('userInfo').style.display = 'none';
        }
    },

    logout: function() {
        localStorage.removeItem('user');
        this.currentUser = null;
        this.updateNav();
        this.navigate('login');
    },

    // Handlers
    handleRegister: async function(e) {
        e.preventDefault();
        this.startLoading('btnRegisterSubmit');

        try {
            const name = document.getElementById('regName').value;
            const email = document.getElementById('regEmail').value;
            const role = document.getElementById('regRole').value;
            const password = document.getElementById('regPassword').value;

            // Generate Local Key Pairs
            const encryptKeyPair = await secureCrypto.generateRSAKeyPair();
            const signKeyPair = await secureCrypto.generateRSAKeyPairForSigning();
            
            const encryptPubKeyPem = await secureCrypto.exportPublicKey(encryptKeyPair.publicKey);
            const encryptPrivKeyPem = await secureCrypto.exportPrivateKey(encryptKeyPair.privateKey);
            
            const signPubKeyPem = await secureCrypto.exportPublicKey(signKeyPair.publicKey);
            const signPrivKeyPem = await secureCrypto.exportPrivateKey(signKeyPair.privateKey);
            
            // Combine public keys for storage
            const combinedPublicKey = JSON.stringify({
                encrypt: encryptPubKeyPem,
                sign: signPubKeyPem
            });

            // Combine private keys for user download
            const combinedPrivateKey = "----- GovExchange System Auto-Generated Keys -----\n" +
            "Name: " + name + "\n" +
            "Email: " + email + "\n" +
            "Role: " + role + "\n" +
            "Keep this file extremely secure. Do not share!\n\n" +
            "=== DECRYPTION PRIVATE KEY (RSA-OAEP) ===\n" +
            encryptPrivKeyPem + "\n\n" +
            "=== SIGNING PRIVATE KEY (RSA-PSS) ===\n" +
            signPrivKeyPem;

            // Download Private Key File
            const blob = new Blob([combinedPrivateKey], { type: 'application/x-pem-file' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = "private_keys_" + email + ".pem";
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
            URL.revokeObjectURL(url);

            // Send to DB using exact fetch request logic specified
            const response = await fetch(this.apiBase + "/register", {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({ name: name, email: email, role: role, password: password, public_key: combinedPublicKey })
            });

            const data = await response.json();
            
            if (data.success) {
                this.showAlert('registerAlert', 'Registration successful! Private key downloaded.', 'success');
                setTimeout(() => this.navigate('login'), 2000);
            } else {
                this.showAlert('registerAlert', data.error, 'error');
            }
        } catch (error) {
            console.error(error);
            this.showAlert('registerAlert', 'Error during registration & key generation.', 'error');
        } finally {
            this.stopLoading('btnRegisterSubmit');
        }
    },

    handleLogin: async function(e) {
        e.preventDefault();
        this.startLoading('btnLoginSubmit');

        try {
            const email = document.getElementById('logEmail').value;
            const password = document.getElementById('logPassword').value;

            const response = await fetch(this.apiBase + "/login", {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ email: email, password: password })
            });

            const data = await response.json();
            
            if (data.success) {
                this.currentUser = data.user;
                localStorage.setItem('user', JSON.stringify(data.user));
                this.updateNav();
                this.navigate('dashboard');
            } else {
                this.showAlert('loginAlert', data.error, 'error');
            }
        } catch (error) {
            console.error(error);
            this.showAlert('loginAlert', 'Error connecting to server.', 'error');
        } finally {
            this.stopLoading('btnLoginSubmit');
        }
    },

    loadUsersForDropdown: async function() {
        try {
            const response = await fetch(this.apiBase + "/users");
            const data = await response.json();
            
            if (data.success) {
                const select = document.getElementById('compReceiver');
                select.innerHTML = '<option value="">Select recipient...</option>';
                
                data.users.forEach(u => {
                    if (u.user_id !== this.currentUser.user_id) {
                        const opt = document.createElement('option');
                        opt.value = u.user_id;
                        opt.dataset.pubkey = u.public_key;
                        opt.textContent = u.name + " - " + u.role;
                        select.appendChild(opt);
                    }
                });
            }
        } catch (e) {
            console.error("Failed to load users:", e);
        }
    },

    handleSendMessage: async function(e) {
        e.preventDefault();
        this.startLoading('btnSendSubmit');

        try {
            const selectEl = document.getElementById('compReceiver');
            const receiverId = selectEl.value;
            const receiverPubKeyJson = JSON.parse(selectEl.options[selectEl.selectedIndex].dataset.pubkey);
            const messageText = document.getElementById('compMessage').value;
            const fileInput = document.getElementById('compFile');
            
            if (!receiverId || !receiverPubKeyJson) {
                this.showAlert('composeAlert', 'Please select a recipient.', 'error');
                this.stopLoading('btnSendSubmit');
                return;
            }

            let senderSignPrivKeyPem = await this.promptForSenderPrivateKey('sign');
            if(!senderSignPrivKeyPem) {
                 this.showAlert('composeAlert', 'Signing Private Key required to send.', 'error');
                 this.stopLoading('btnSendSubmit');
                 return;
            }

            let fileBuffer = null;
            if (fileInput.files.length > 0) {
                const file = fileInput.files[0];
                fileBuffer = await file.arrayBuffer();
            }

            let encryptedPayload;
            try {
                // Encrypt Request
                encryptedPayload = await secureCrypto.encryptMessageAndFile(
                    messageText,
                    fileBuffer,
                    receiverPubKeyJson.encrypt, // receiver's public encryption key
                    senderSignPrivKeyPem        // sender's private signing key
                );
            } catch (err) {
                console.error("Signing Error:", err);
                this.showAlert('composeAlert', 'Invalid private key or format.', 'error');
                this.stopLoading('btnSendSubmit');
                return;
            }

            // Send to Server
            const payloadToSend = {
                sender_id: this.currentUser.user_id,
                receiver_id: receiverId,
                encrypted_message: encryptedPayload.encrypted_message,
                encrypted_file: encryptedPayload.encrypted_file,
                encrypted_key: encryptedPayload.encrypted_key,
                iv: encryptedPayload.iv,
                signature: encryptedPayload.signature
            };

            const response = await fetch(this.apiBase + "/send-message", {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payloadToSend)
            });

            const data = await response.json();
            if (data.success) {
                this.showAlert('composeAlert', 'Message Encrypted and Sent Successfully!', 'success');
                document.getElementById('formCompose').reset();
            } else {
                this.showAlert('composeAlert', data.error, 'error');
            }

        } catch (error) {
            console.error(error);
            this.showAlert('composeAlert', 'Encryption or Network Error.', 'error');
        } finally {
            this.stopLoading('btnSendSubmit');
        }
    },

    loadInbox: async function() {
        try {
            document.getElementById('inboxList').innerHTML = '<div class="loader" style="display:block; margin: 2rem auto;"></div>';
            
            const response = await fetch(this.apiBase + "/messages/" + this.currentUser.user_id);
            const data = await response.json();
            
            const container = document.getElementById('inboxList');
            container.innerHTML = '';
            
            if (data.success && data.messages.length > 0) {
                data.messages.forEach(msg => {
                    const date = new Date(msg.timestamp).toLocaleString();
                    const el = document.createElement('div');
                    el.className = 'message-item';
                    el.onclick = () => this.openMessage(msg.message_id);
                    
                    const attHtml = msg.has_file ? '<div class="has-attachment"><i class="fa-solid fa-paperclip"></i> Attachment</div>' : '';
                    
                    el.innerHTML = '<div class="message-header"><span class="sender-name">' + msg.sender_name + '</span><span class="message-time">' + date + '</span></div><div style="font-size: 0.8rem; color: var(--text-muted); margin-top: 0.25rem;"><i class="fa-solid fa-lock" style="font-size: 0.7rem;"></i> Encrypted Payload</div>' + attHtml;
                    container.appendChild(el);
                });
            } else {
                container.innerHTML = '<p class="text-center" style="color: var(--text-muted);">Inbox is empty.</p>';
            }
        } catch (error) {
            console.error(error);
        }
    },

    loadSent: async function() {
        try {
            document.getElementById('sentList').innerHTML = '<div class="loader" style="display:block; margin: 2rem auto;"></div>';
            const response = await fetch(this.apiBase + "/sent-messages/" + this.currentUser.user_id);
            const data = await response.json();
            const container = document.getElementById('sentList');
            container.innerHTML = '';
            if (data.success && data.messages.length > 0) {
                data.messages.forEach(msg => {
                    const date = new Date(msg.timestamp).toLocaleString();
                    const el = document.createElement('div');
                    el.className = 'message-item';
                    const attHtml = msg.has_file ? '<div class="has-attachment"><i class="fa-solid fa-paperclip"></i> Attachment</div>' : '';
                    el.innerHTML = '<div class="message-header"><span class="sender-name">To: ' + msg.receiver_name + '</span><span class="message-time">' + date + '</span></div><div style="font-size: 0.8rem; color: var(--text-muted); margin-top: 0.25rem;"><i class="fa-solid fa-lock" style="font-size: 0.7rem;"></i> E2E Encrypted</div>' + attHtml;
                    container.appendChild(el);
                });
            } else {
                container.innerHTML = '<p class="text-center" style="color: var(--text-muted);">No messages sent.</p>';
            }
        } catch (error) {
            console.error(error);
        }
    },

    loadLogs: async function() {
        try {
            document.getElementById('logsList').innerHTML = '<tr><td colspan="4" class="text-center"><div class="loader" style="display:block; margin: 2rem auto;"></div></td></tr>';
            const response = await fetch(this.apiBase + "/logs");
            const data = await response.json();
            const container = document.getElementById('logsList');
            container.innerHTML = '';
            
            if (data.success && data.logs.length > 0) {
                data.logs.forEach(log => {
                    const date = new Date(log.timestamp).toLocaleString();
                    const style = log.tampering_detected ? 'color: var(--danger); font-weight: bold;' : 'color: var(--success);';
                    const msg = log.tampering_detected ? 'TAMPERED / FAILED' : 'VERIFIED';
                    
                    const el = document.createElement('tr');
                    el.style.borderBottom = '1px solid var(--border-color)';
                    el.innerHTML = '<td style="padding: 1rem 0.5rem; white-space: nowrap;">' + date + '</td><td style="padding: 1rem 0.5rem;">#' + log.message_id + '</td><td style="padding: 1rem 0.5rem;">' + log.sender_name + ' &rarr; ' + log.receiver_name + '</td><td style="padding: 1rem 0.5rem; ' + style + '">' + msg + '</td>';
                    container.appendChild(el);
                });
            } else {
                container.innerHTML = '<tr><td colspan="4" class="text-center" style="padding: 2rem;">No system logs available.</td></tr>';
            }
        } catch (error) {
            console.error(error);
        }
    },

    openMessage: async function(msgId) {
        try {
            const response = await fetch(this.apiBase + "/message/" + msgId);
            const data = await response.json();
            
            if (data.success) {
                this.currentMessageToDecrypt = data.message;
                
                // Show Read tab with encrypted data first
                document.querySelectorAll('.nav-item').forEach(el => el.classList.remove('active'));
                document.getElementById('content-inbox').style.display = 'none';
                document.getElementById('content-read').style.display = 'block';
                
                const container = document.getElementById('readMessageContainer');
                container.innerHTML = '<div class="glass-card message-card"><div class="message-header mb-4"><h2>From: ' + this.currentMessageToDecrypt.sender_name + '</h2><span class="message-time">' + new Date(this.currentMessageToDecrypt.timestamp).toLocaleString() + '</span></div><div class="verify-badge failed" style="background: rgba(255,165,0,0.1); color: orange; border-color: rgba(255,165,0,0.3);"><i class="fa-solid fa-lock"></i> Message Encrypted (Key Required)</div><div class="message-body" style="font-family: monospace; word-break: break-all; font-size: 0.8rem; color: var(--text-muted);">' + this.currentMessageToDecrypt.encrypted_message.substring(0, 500) + '...</div><button class="primary mt-4" onclick="app.requestKeyForDecryption()"><i class="fa-solid fa-key"></i> Supply Private Key to Read</button></div>';

            }
        } catch (e) {
            console.error(e);
        }
    },

    requestKeyForDecryption: function() {
        document.getElementById('keyModal').classList.add('active');
        document.getElementById('privateKeyFile').value = '';
        document.getElementById('privateKeyText').value = '';
        document.getElementById('modalAlert').style.display = 'none';
    },

    closeModal: function() {
        document.getElementById('keyModal').classList.remove('active');
    },

    handleKeyFileSelect: function() {
        const file = document.getElementById('privateKeyFile').files[0];
        if (file) {
            const reader = new FileReader();
            reader.onload = (e) => {
                document.getElementById('privateKeyText').value = e.target.result;
            };
            reader.readAsText(file);
        }
    },

    decryptAndVerifyMessage: async function() {
        if (!this.currentMessageToDecrypt) return;
        
        const fullKeyText = document.getElementById('privateKeyText').value;
        if (!fullKeyText) {
            this.showAlert('modalAlert', 'Please provide a private key file or text.', 'error');
            return;
        }

        // We need the DECRYPTION key (RSA-OAEP) which was the first block generated
        // The file contains both. We need to extract the chunk for DECRYPTION PRIVATE KEY
        let decryptKeyPem = "";
        try {
            const lines = fullKeyText.split('\n');
            let capture = false;
            let tempKey = [];
            for (let i = 0; i < lines.length; i++) {
                let line = lines[i].trim();
                if(line.includes('=== DECRYPTION PRIVATE KEY')) {
                    capture = true;
                } else if(capture && line.includes('-----BEGIN PRIVATE KEY-----')) {
                    tempKey.push(line);
                } else if(capture && line.includes('-----END PRIVATE KEY-----')) {
                    tempKey.push(line);
                    break;
                } else if(capture && tempKey.length > 0) {
                    tempKey.push(line);
                } else if (!capture && line.includes('-----BEGIN PRIVATE KEY-----')) {
                     tempKey.push(line);
                     capture = true;
                }
            }
            decryptKeyPem = tempKey.join('\n');
        } catch (e) {
            decryptKeyPem = fullKeyText; // Fallback
        }

        this.startLoading('btnDecryptMsg');
        
        try {
            const senderPubKeyJson = JSON.parse(this.currentMessageToDecrypt.sender_public_key);
            const senderSignPubKeyPem = senderPubKeyJson.sign;
            
            const payload = {
                encrypted_message: this.currentMessageToDecrypt.encrypted_message,
                encrypted_file: this.currentMessageToDecrypt.encrypted_file,
                encrypted_key: this.currentMessageToDecrypt.encrypted_key,
                iv: this.currentMessageToDecrypt.iv,
                signature: this.currentMessageToDecrypt.signature
            };

            const result = await secureCrypto.decryptMessageAndFile(
                payload,
                decryptKeyPem,
                senderSignPubKeyPem
            );

            // Log Verification Status Server-side
            await fetch(this.apiBase + "/verify", {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    message_id: this.currentMessageToDecrypt.message_id,
                    verification_status: result.success ? 'Verified' : 'Tampered',
                    tampering_detected: !result.success
                })
            });

            if (!result.success) {
                this.showAlert('modalAlert', result.error, 'error');
                
                // Show tamper alert in UI
                this.closeModal();
                const container = document.getElementById('readMessageContainer');
                container.innerHTML = '<div class="glass-card message-card" style="border-color: var(--danger);"><div class="message-header mb-4"><h2>From: ' + this.currentMessageToDecrypt.sender_name + '</h2></div><div class="alert-box alert-error" style="display:block; margin-bottom: 1rem; border-left-width: 8px;"><strong><i class="fa-solid fa-triangle-exclamation"></i> ' + result.error + '</strong><p style="margin-top:0.5rem; font-size: 0.85rem;">The message hash or signature does not match. It may have been modified by a Man-in-the-Middle or the sender\'s identity cannot be verified.</p></div></div>';
                return;
            }

            // Success => Render decrypted data
            this.closeModal();
            const container = document.getElementById('readMessageContainer');
            
            let attachmentHtml = '';
            if (result.fileBuffer) {
                // If it's an image, render preview
                const blob = new Blob([result.fileBuffer]);
                const url = URL.createObjectURL(blob);
                
                attachmentHtml = '<div class="attachment-preview mt-4"><h4 style="margin-bottom: 0.5rem; font-size: 0.9rem; color: var(--secondary);"><i class="fa-solid fa-paperclip"></i> Decrypted Attachment</h4><img src="' + url + '" alt="Decrypted Attachment" /><br/><a href="' + url + '" download="Secure_Download" class="link"><i class="fa-solid fa-download"></i> Download File</a></div>';
            }

            container.innerHTML = '<div class="glass-card message-card" style="border-color: var(--success); box-shadow: 0 0 15px rgba(16, 185, 129, 0.2);"><div class="message-header mb-4"><h2>From: ' + this.currentMessageToDecrypt.sender_name + '</h2><span class="message-time">' + new Date(this.currentMessageToDecrypt.timestamp).toLocaleString() + '</span></div><div class="verify-badge success"><i class="fa-solid fa-shield-check"></i> E2EE Verified & Authentic</div><div class="message-body">' + result.message + '</div>' + attachmentHtml + '</div>';

        } catch (error) {
            console.error(error);
            this.showAlert('modalAlert', 'Decryption completely failed. Wrong Key?', 'error');
        } finally {
            this.stopLoading('btnDecryptMsg');
        }
    },


    // Quick prompt for Sender Private Key to sign OUTGOING messages
    promptForSenderPrivateKey: function(type) {
        return new Promise((resolve) => {
            // Simplified modal injection for demo
            const manualKey = prompt("SECURITY REQUIRED: Paste your PRIVATE SIGNING KEY to sign the payload (include BEGIN and END lines):");
            if (manualKey) {
                resolve(manualKey);
            } else {
                resolve(null);
            }
        });
    }

};

// Initialize App
document.addEventListener('DOMContentLoaded', () => {
    app.init();
});
