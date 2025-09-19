# 🔐 ZK Membership Proofs

> 🎭 Prove you belong to a group without revealing your identity!

## 🌟 Overview

This smart contract implements **Zero-Knowledge Membership Proofs** on the Stacks blockchain using Clarity. Members can cryptographically prove they belong to a group without revealing which specific member they are - a fundamental concept in privacy-preserving cryptography! 🕵️‍♂️

## ✨ Features

- 🏗️ **Group Creation**: Create private membership groups
- 🤝 **Anonymous Joining**: Join groups using cryptographic commitments  
- 🔒 **ZK Proofs**: Prove membership without revealing identity
- 🌳 **Merkle Trees**: Efficient membership verification using tree structures
- 🚫 **Nullifiers**: Prevent double-spending of proofs
- ⚡ **Challenge-Response**: Secure proof verification system

## 🚀 Getting Started

### Prerequisites
- 📦 [Clarinet](https://github.com/hirosystems/clarinet) installed
- 🦀 Rust toolchain
- 🖥️ Node.js (for testing utilities)

### Installation

```bash
# Clone the repository
git clone <your-repo-url>
cd ZK-Membership-Proofs

# Install dependencies  
npm install

# Run tests
clarinet test
```

## 📚 Usage Guide

### 1️⃣ Creating a Group

```clarity
;; Only contract owner can create groups
(contract-call? .zk-membership-proofs create-group "Secret Society")
```

**Returns:** Group ID for the new group

### 2️⃣ Joining a Group

```clarity
;; Generate a random 32-byte secret (keep this private!)
(define-constant my-secret 0x1234567890abcdef...)

;; Join the group
(contract-call? .zk-membership-proofs join-group u1 my-secret)
```

**Returns:** Your commitment hash (public identifier)

### 3️⃣ Proving Membership

```clarity
;; Generate proof components
(let (
    (challenge (unwrap! (contract-call? .zk-membership-proofs generate-challenge) (err u1)))
    (nullifier (keccak256 (concat my-secret challenge)))
    (response (keccak256 (concat my-secret challenge)))
    (merkle-path (list 0x...)) ;; Path from your commitment to root
)
  (contract-call? .zk-membership-proofs prove-membership 
    u1 nullifier challenge response merkle-path)
)
```

**Returns:** Proof hash that can be publicly verified

### 4️⃣ Verifying a Proof

```clarity
(contract-call? .zk-membership-proofs verify-proof proof-hash)
```

**Returns:** Verification result with group info

## 🔧 Contract Functions

### 📝 Write Functions

| Function | Description | Access |
|----------|-------------|---------|
| `create-group` | Create a new membership group | Owner only |
| `join-group` | Join a group with secret commitment | Public |
| `prove-membership` | Generate ZK proof of membership | Public |
| `deactivate-group` | Disable a group | Admin only |

### 👀 Read Functions

| Function | Description |
|----------|-------------|
| `get-group-info` | Get group details |
| `get-member-info` | Get member commitment info |
| `verify-proof` | Verify an existing proof |
| `is-nullifier-used` | Check if nullifier was used |
| `get-contract-stats` | Get contract statistics |

## 🛡️ Security Features

- 🔐 **Commitment Scheme**: Members commit to secrets without revealing them
- 🌳 **Merkle Tree Verification**: Efficient proof of inclusion in group
- 🚫 **Nullifier System**: Prevents proof reuse and double-spending
- ⏰ **Block-based Challenges**: Time-dependent challenge generation
- 🔒 **Hash-based Privacy**: All sensitive data is cryptographically hashed

## 🎯 Use Cases

- 🗳️ **Anonymous Voting**: Vote without revealing voter identity
- 💰 **Private Airdrops**: Claim tokens without doxxing wallet history  
- 🎫 **Exclusive Access**: Prove membership in VIP groups
- 🏛️ **Whistleblowing**: Anonymous reporting within organizations
- 🎮 **Gaming**: Prove achievements without revealing account details

## 🧪 Testing

```bash
# Run all tests
clarinet test

# Run specific test file
clarinet test tests/zk_membership_test.ts

# Deploy locally
clarinet deploy --network=devnet
```

## 📊 Contract Statistics

The contract tracks:
- 📈 Total groups created
- 🔢 Total proofs generated  
- 🆔 Next available group ID
- 👥 Members per group
- ⏱️ Proof timestamps

## ⚠️ Important Notes

### 🔑 Secret Management
- **NEVER** share your member secret
- Store secrets securely offline
- Each secret can only join one group
- Lost secrets = lost membership access

### 🌳 Merkle Path Generation
- You need to maintain your own merkle path
- Path updates when new members join
- Off-chain indexing recommended for efficiency

### 🚫 Nullifier Usage  
- Each nullifier can only be used once
- Generated from secret + group + challenge
- Prevents proof replay attacks

## 🤝 Contributing

1. 🍴 Fork the repository
2. 🌿 Create feature branch (`git checkout -b feature/amazing-feature`)
3. 💾 Commit changes (`git commit -m 'Add amazing feature'`)
4. 📤 Push to branch (`git push origin feature/amazing-feature`)
5. 🔄 Open a Pull Request

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 🙏 Acknowledgments

- 🔗 Built on Stacks blockchain
- 🦀 Powered by Clarity smart contracts
- 🧮 Inspired by ZK-SNARKs research
- 🌟 Community-driven development

---

**⚡ Ready to prove your membership anonymously? Let's go!** 🚀
