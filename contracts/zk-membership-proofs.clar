;; ZK Membership Proofs Contract
;; Prove group membership without revealing identity using commitment-based proofs

(define-constant ERR-NOT-AUTHORIZED (err u100))
(define-constant ERR-GROUP-NOT-FOUND (err u101))
(define-constant ERR-MEMBER-NOT-FOUND (err u102))
(define-constant ERR-ALREADY-MEMBER (err u103))
(define-constant ERR-INVALID-PROOF (err u104))
(define-constant ERR-GROUP-ALREADY-EXISTS (err u105))
(define-constant ERR-COMMITMENT-EXISTS (err u106))
(define-constant ERR-INVALID-COMMITMENT (err u107))
(define-constant ERR-PROOF-EXPIRED (err u108))
(define-constant ERR-MEMBER-REVOKED (err u109))
(define-constant ERR-SAME-OWNER (err u110))

(define-constant ZERO-ROOT 0x0000000000000000000000000000000000000000)

(define-data-var contract-owner principal tx-sender)

(define-map groups
    { group-id: uint }
    {
        name: (string-ascii 64),
        admin: principal,
        member-count: uint,
        commitment-tree-root: (buff 20),
        created-at: uint,
        is-active: bool,
    }
)

(define-map group-root-history
    {
        group-id: uint,
        root: (buff 20),
    }
    {
        set-at: uint,
    }
)

(define-map group-members
    {
        group-id: uint,
        member-hash: (buff 20),
    }
    {
        commitment: (buff 20),
        nullifier: (buff 20),
        added-at: uint,
        is-active: bool,
    }
)

(define-map member-commitments
    { commitment: (buff 20) }
    {
        group-id: uint,
        nullifier-hash: (buff 20),
        created-at: uint,
    }
)

(define-map proof-verifications
    { proof-hash: (buff 20) }
    {
        group-id: uint,
        nullifier: (buff 20),
        verified-at: uint,
        challenge: (buff 20),
        response: (buff 20),
    }
)

(define-map nullifier-registry
    { nullifier: (buff 20) }
    {
        group-id: uint,
        used-at: uint,
        proof-hash: (buff 20),
    }
)

(define-map member-revocations
    {
        group-id: uint,
        member-hash: (buff 20),
    }
    {
        revoked-at: uint,
        revoked-by: principal,
        reason: (string-ascii 128),
    }
)

(define-map group-moderators
    {
        group-id: uint,
        moderator: principal,
    }
    {
        added-at: uint,
        is-active: bool,
    }
)

(define-map group-join-fees
    { group-id: uint }
    { fee: uint }
)

(define-data-var next-group-id uint u1)
(define-data-var total-groups uint u0)
(define-data-var total-proofs uint u0)

(define-private (hash-commitment
        (member-secret (buff 32))
        (group-id uint)
    )
    (hash160 (concat member-secret (unwrap-panic (to-consensus-buff? group-id))))
)

(define-private (generate-nullifier
        (member-secret (buff 32))
        (group-id uint)
        (nonce uint)
    )
    (hash160 (concat (hash160 member-secret)
        (concat (unwrap-panic (to-consensus-buff? group-id))
            (unwrap-panic (to-consensus-buff? nonce))
        )))
)

(define-private (verify-merkle-path
        (leaf (buff 20))
        (path (list 10 (buff 20)))
        (root (buff 20))
    )
    (fold merkle-step path leaf)
)

(define-private (merkle-step
        (sibling (buff 20))
        (current (buff 20))
    )
    (if (< (len current) (len sibling))
        (hash160 (concat current sibling))
        (hash160 (concat sibling current))
    )
)

(define-private (buff-from-uint-be (value uint))
    (unwrap-panic (to-consensus-buff? value))
)

(define-private (record-group-root
        (group-id uint)
        (root (buff 20))
    )
    (begin
        (map-set group-root-history { group-id: group-id, root: root } { set-at: burn-block-height })
        true
    )
)

(define-private (update-merkle-root
        (group-id uint)
        (new-leaf (buff 20))
    )
    (match (map-get? groups { group-id: group-id })
        group-data (let (
                (current-root (get commitment-tree-root group-data))
                (new-root (if (is-eq current-root ZERO-ROOT)
                    new-leaf
                    (hash160 (concat current-root new-leaf))
                ))
            )
            (begin
                (map-set groups { group-id: group-id }
                    (merge group-data { commitment-tree-root: new-root })
                )
                (record-group-root group-id new-root)
                true
            )
        )
        false
    )
)

(define-public (create-group (name (string-ascii 64)))
    (let ((group-id (var-get next-group-id)))
        (asserts! (is-eq tx-sender (var-get contract-owner)) ERR-NOT-AUTHORIZED)
        (asserts! (is-none (map-get? groups { group-id: group-id }))
            ERR-GROUP-ALREADY-EXISTS
        )

        (map-set groups { group-id: group-id } {
            name: name,
            admin: tx-sender,
            member-count: u0,
            commitment-tree-root: ZERO-ROOT,
            created-at: burn-block-height,
            is-active: true,
        })

        (record-group-root group-id ZERO-ROOT)
        (var-set next-group-id (+ group-id u1))
        (var-set total-groups (+ (var-get total-groups) u1))

        (ok group-id)
    )
)

(define-public (join-group
        (group-id uint)
        (member-secret (buff 32))
    )
    (let (
            (group-data (unwrap! (map-get? groups { group-id: group-id }) ERR-GROUP-NOT-FOUND))
            (commitment (hash-commitment member-secret group-id))
            (member-hash (hash160 (concat (unwrap-panic (to-consensus-buff? tx-sender)) member-secret)))
            (nullifier (generate-nullifier member-secret group-id u0))
            (fee-info (map-get? group-join-fees { group-id: group-id }))
            (fee (default-to u0 (get fee fee-info)))
        )
        (asserts! (get is-active group-data) ERR-GROUP-NOT-FOUND)
        (asserts!
            (is-none (map-get? group-members {
                group-id: group-id,
                member-hash: member-hash,
            }))
            ERR-ALREADY-MEMBER
        )
        (asserts!
            (is-none (map-get? member-commitments { commitment: commitment }))
            ERR-COMMITMENT-EXISTS
        )

        (if (> fee u0)
            (try! (stx-transfer? fee tx-sender (get admin group-data)))
            true
        )

        (map-set group-members {
            group-id: group-id,
            member-hash: member-hash,
        } {
            commitment: commitment,
            nullifier: nullifier,
            added-at: burn-block-height,
            is-active: true,
        })

        (map-set member-commitments { commitment: commitment } {
            group-id: group-id,
            nullifier-hash: (hash160 nullifier),
            created-at: burn-block-height,
        })

        (update-merkle-root group-id commitment)

        (map-set groups { group-id: group-id }
            (merge group-data { member-count: (+ (get member-count group-data) u1) })
        )

        (ok commitment)
    )
)

(define-public (prove-membership
        (group-id uint)
        (nullifier (buff 20))
        (challenge (buff 20))
        (response (buff 20))
        (merkle-path (list 10 (buff 20)))
        (member-hash (buff 20))
    )
    (let (
            (group-data (unwrap! (map-get? groups { group-id: group-id }) ERR-GROUP-NOT-FOUND))
            (proof-hash (hash160 (concat nullifier (concat challenge response))))
            (commitment (hash160 (concat response challenge)))
            (root (get commitment-tree-root group-data))
            (revocation-check (map-get? member-revocations {
                group-id: group-id,
                member-hash: member-hash,
            }))
        )
        (asserts! (get is-active group-data) ERR-GROUP-NOT-FOUND)
        (asserts! (is-none revocation-check) ERR-MEMBER-REVOKED)
        (asserts!
            (is-none (map-get? nullifier-registry { nullifier: nullifier }))
            ERR-INVALID-PROOF
        )
        (asserts! (> (len merkle-path) u0) ERR-INVALID-PROOF)

        (asserts! (is-eq (verify-merkle-path commitment merkle-path root) root)
            ERR-INVALID-PROOF
        )

        (map-set proof-verifications { proof-hash: proof-hash } {
            group-id: group-id,
            nullifier: nullifier,
            verified-at: burn-block-height,
            challenge: challenge,
            response: response,
        })

        (map-set nullifier-registry { nullifier: nullifier } {
            group-id: group-id,
            used-at: burn-block-height,
            proof-hash: proof-hash,
        })

        (var-set total-proofs (+ (var-get total-proofs) u1))

        (ok proof-hash)
    )
)

(define-public (verify-proof (proof-hash (buff 20)))
    (let ((proof-data (unwrap! (map-get? proof-verifications { proof-hash: proof-hash })
            ERR-INVALID-PROOF
        )))
        (ok {
            group-id: (get group-id proof-data),
            verified-at: (get verified-at proof-data),
            is-valid: true,
        })
    )
)

(define-public (deactivate-group (group-id uint))
    (let ((group-data (unwrap! (map-get? groups { group-id: group-id }) ERR-GROUP-NOT-FOUND)))
        (asserts!
            (or (is-eq tx-sender (get admin group-data)) (is-eq tx-sender (var-get contract-owner)))
            ERR-NOT-AUTHORIZED
        )

        (map-set groups { group-id: group-id }
            (merge group-data { is-active: false })
        )

        (ok true)
    )
)

(define-public (transfer-group-ownership
        (group-id uint)
        (new-owner principal)
    )
    (let ((group-data (unwrap! (map-get? groups { group-id: group-id }) ERR-GROUP-NOT-FOUND)))
        (asserts! (is-eq tx-sender (get admin group-data)) ERR-NOT-AUTHORIZED)
        (asserts! (not (is-eq tx-sender new-owner)) ERR-SAME-OWNER)
        
        (map-set groups { group-id: group-id }
            (merge group-data { admin: new-owner })
        )
        (ok true)
    )
)

(define-public (revoke-member
        (group-id uint)
        (member-hash (buff 20))
        (reason (string-ascii 128))
    )
    (let (
            (group-data (unwrap! (map-get? groups { group-id: group-id }) ERR-GROUP-NOT-FOUND))
            (member-data (unwrap! (map-get? group-members {
                group-id: group-id,
                member-hash: member-hash,
            }) ERR-MEMBER-NOT-FOUND))
        )
        (asserts!
            (or (is-eq tx-sender (get admin group-data)) (is-eq tx-sender (var-get contract-owner)))
            ERR-NOT-AUTHORIZED
        )
        (asserts! (get is-active member-data) ERR-MEMBER-NOT-FOUND)

        (map-set member-revocations {
            group-id: group-id,
            member-hash: member-hash,
        } {
            revoked-at: burn-block-height,
            revoked-by: tx-sender,
            reason: reason,
        })

        (map-set group-members {
            group-id: group-id,
            member-hash: member-hash,
        }
            (merge member-data { is-active: false })
        )

        (map-set groups { group-id: group-id }
            (merge group-data { member-count: (- (get member-count group-data) u1) })
        )

        (ok true)
    )
)

(define-public (set-moderator-status
        (group-id uint)
        (moderator principal)
        (is-active bool)
    )
    (let (
            (group-data (unwrap! (map-get? groups { group-id: group-id }) ERR-GROUP-NOT-FOUND))
            (current (map-get? group-moderators { group-id: group-id, moderator: moderator }))
        )
        (asserts!
            (or (is-eq tx-sender (get admin group-data)) (is-eq tx-sender (var-get contract-owner)))
            ERR-NOT-AUTHORIZED
        )
        (map-set group-moderators { group-id: group-id, moderator: moderator }
            (if (is-some current)
                (merge (unwrap-panic current) { is-active: is-active, added-at: burn-block-height })
                { added-at: burn-block-height, is-active: is-active }
            )
        )
        (ok true)
    )
)

(define-read-only (is-moderator
        (group-id uint)
        (wallet principal)
    )
    (match (map-get? group-moderators { group-id: group-id, moderator: wallet })
        data (get is-active data)
        false
    )
)

(define-public (moderator-revoke-member
        (group-id uint)
        (member-hash (buff 20))
        (reason (string-ascii 128))
    )
    (let (
            (group-data (unwrap! (map-get? groups { group-id: group-id }) ERR-GROUP-NOT-FOUND))
            (mod-data (unwrap! (map-get? group-moderators { group-id: group-id, moderator: tx-sender }) ERR-NOT-AUTHORIZED))
            (member-data (unwrap! (map-get? group-members {
                group-id: group-id,
                member-hash: member-hash,
            }) ERR-MEMBER-NOT-FOUND))
        )
        (asserts! (get is-active mod-data) ERR-NOT-AUTHORIZED)
        (asserts! (get is-active member-data) ERR-MEMBER-NOT-FOUND)
        (map-set member-revocations {
            group-id: group-id,
            member-hash: member-hash,
        } {
            revoked-at: burn-block-height,
            revoked-by: tx-sender,
            reason: reason,
        })
        (map-set group-members {
            group-id: group-id,
            member-hash: member-hash,
        }
            (merge member-data { is-active: false })
        )
        (map-set groups { group-id: group-id }
            (merge group-data { member-count: (- (get member-count group-data) u1) })
        )
        (ok true)
    )
)

(define-public (leave-group
        (group-id uint)
        (member-secret (buff 32))
    )
    (let (
            (group-data (unwrap! (map-get? groups { group-id: group-id }) ERR-GROUP-NOT-FOUND))
            (member-hash (hash160 (concat (unwrap-panic (to-consensus-buff? tx-sender)) member-secret)))
            (member-data (unwrap! (map-get? group-members {
                group-id: group-id,
                member-hash: member-hash,
            }) ERR-MEMBER-NOT-FOUND))
        )
        (asserts! (get is-active member-data) ERR-MEMBER-NOT-FOUND)

        (map-set member-revocations {
            group-id: group-id,
            member-hash: member-hash,
        } {
            revoked-at: burn-block-height,
            revoked-by: tx-sender,
            reason: "self-revocation",
        })

        (map-set group-members {
            group-id: group-id,
            member-hash: member-hash,
        }
            (merge member-data { is-active: false })
        )

        (map-set groups { group-id: group-id }
            (merge group-data { member-count: (- (get member-count group-data) u1) })
        )

        (ok true)
    )
)

(define-public (generate-challenge)
    (let ((random-seed (+ burn-block-height
            (mod (len (unwrap-panic (to-consensus-buff? tx-sender))) u999999)
        )))
        (ok (hash160 (buff-from-uint-be random-seed)))
    )
)

(define-read-only (get-group-info (group-id uint))
    (map-get? groups { group-id: group-id })
)

(define-read-only (get-member-info
        (group-id uint)
        (member-hash (buff 20))
    )
    (map-get? group-members {
        group-id: group-id,
        member-hash: member-hash,
    })
)

(define-read-only (get-commitment-info (commitment (buff 20)))
    (map-get? member-commitments { commitment: commitment })
)

(define-read-only (is-nullifier-used (nullifier (buff 20)))
    (is-some (map-get? nullifier-registry { nullifier: nullifier }))
)

(define-read-only (get-contract-stats)
    {
        total-groups: (var-get total-groups),
        total-proofs: (var-get total-proofs),
        next-group-id: (var-get next-group-id),
    }
)

(define-read-only (get-group-commitment-root (group-id uint))
    (match (map-get? groups { group-id: group-id })
        group-data (some (get commitment-tree-root group-data))
        none
    )
)

(define-read-only (get-group-root-set-at
        (group-id uint)
        (root (buff 20))
    )
    (map-get? group-root-history { group-id: group-id, root: root })
)

(define-read-only (is-group-root-known
        (group-id uint)
        (root (buff 20))
    )
    (is-some (map-get? group-root-history { group-id: group-id, root: root }))
)

(define-read-only (is-member-revoked
        (group-id uint)
        (member-hash (buff 20))
    )
    (is-some (map-get? member-revocations {
        group-id: group-id,
        member-hash: member-hash,
    }))
)

(define-read-only (get-revocation-info
        (group-id uint)
        (member-hash (buff 20))
    )
    (map-get? member-revocations {
        group-id: group-id,
        member-hash: member-hash,
    })
)

(define-public (set-join-fee (group-id uint) (fee uint))
    (let ((group-data (unwrap! (map-get? groups { group-id: group-id }) ERR-GROUP-NOT-FOUND)))
        (asserts! (or (is-eq tx-sender (get admin group-data)) (is-eq tx-sender (var-get contract-owner))) ERR-NOT-AUTHORIZED)
        (map-set group-join-fees { group-id: group-id } { fee: fee })
        (ok true)
    )
)

(define-public (set-group-commitment-root
        (group-id uint)
        (new-root (buff 20))
    )
    (let ((group-data (unwrap! (map-get? groups { group-id: group-id }) ERR-GROUP-NOT-FOUND)))
        (asserts! (get is-active group-data) ERR-GROUP-NOT-FOUND)
        (asserts!
            (or (is-eq tx-sender (get admin group-data)) (is-eq tx-sender (var-get contract-owner)))
            ERR-NOT-AUTHORIZED
        )
        (asserts! (not (is-eq new-root ZERO-ROOT)) ERR-INVALID-COMMITMENT)
        (map-set groups { group-id: group-id } (merge group-data { commitment-tree-root: new-root }))
        (record-group-root group-id new-root)
        (ok true)
    )
)

(define-read-only (get-join-fee (group-id uint))
    (default-to u0 (get fee (map-get? group-join-fees { group-id: group-id })))
)
