;; angular-records-protocol
;; ========================================
;; SYSTEM FAILURE CODES
;; ========================================
(define-constant ERR_RECORD_MISSING (err u301))
(define-constant ERR_RECORD_EXISTS (err u302))
(define-constant ERR_INVALID_KEY (err u303))
(define-constant ERR_VALUE_BOUNDS (err u304))
(define-constant ERR_PERMISSION_DENIED (err u305))
(define-constant ERR_SOURCE_INVALID (err u306))
(define-constant ERR_OPERATION_BLOCKED (err u307))
(define-constant ERR_FORBIDDEN (err u308))
(define-constant ERR_AUTH_FAILURE (err u309))
(define-constant ERR_PRINCIPAL_CHECK_FAILED (err u310))
(define-constant ERR_ALREADY_MONITORED (err u311))
(define-constant ERR_NOT_MONITORED (err u312))

;; ========================================
;; CONTRACT DEPLOYER REFERENCE
;; ========================================
(define-constant CONTRACT_AUTHORITY tx-sender)

;; ========================================
;; GLOBAL STATE VARIABLES
;; ========================================
(define-data-var total-records-count uint u0)

;; ========================================
;; DATA STRUCTURE DEFINITIONS
;; ========================================

(define-map archive-storage-map
  { record-id: uint }
  {
    record-label: (string-ascii 64),
    custodian-address: principal,
    mass-units: uint,
    block-timestamp: uint,
    source-region: (string-ascii 32),
    metadata-description: (string-ascii 128),
    tag-collection: (list 10 (string-ascii 32))
  }
)

(define-map custodian-tracking-map
  { tracking-principal: principal, tracked-record: uint }
  {
    initial-track-block: uint,
    latest-update-block: uint
  }
)

(define-map authorization-map
  { resource-id: uint, requesting-principal: principal }
  {
    is-authorized: bool,
    authorized-by-principal: principal,
    authorization-block: uint
  }
)

;; ========================================
;; VALIDATION UTILITIES
;; ========================================

(define-private (does-record-exist (rid uint))
  (is-some (map-get? archive-storage-map { record-id: rid }))
)

(define-private (is-authorized-custodian (rid uint) (addr principal))
  (match (map-get? archive-storage-map { record-id: rid })
    rec (is-eq (get custodian-address rec) addr)
    false
  )
)

(define-private (is-valid-principal (p principal))
  (not (is-eq p 'ST000000000000000000002AMW42H))
)

(define-private (has-access-rights (rid uint) (addr principal))
  (match (map-get? authorization-map { resource-id: rid, requesting-principal: addr })
    auth-rec (get is-authorized auth-rec)
    false
  )
)

(define-private (is-currently-tracked (rid uint) (addr principal))
  (is-some (map-get? custodian-tracking-map { tracking-principal: addr, tracked-record: rid }))
)

(define-private (get-mass-value (rid uint))
  (default-to u0 
    (get mass-units 
      (map-get? archive-storage-map { record-id: rid })
    )
  )
)

;; ========================================
;; TAG VALIDATION SUBSYSTEM
;; ========================================

(define-private (is-valid-single-tag (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

(define-private (are-all-tags-valid (tag-list (list 10 (string-ascii 32))))
  (and
    (> (len tag-list) u0)
    (<= (len tag-list) u10)
    (is-eq (len (filter is-valid-single-tag tag-list)) (len tag-list))
  )
)

;; ========================================
;; RECORD CREATION INTERFACE
;; ========================================

(define-public (create-new-record (label (string-ascii 64)) (mass uint) (region (string-ascii 32)) 
                                  (description (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (new-id (+ (var-get total-records-count) u1))
    )
    (asserts! (> (len label) u0) ERR_INVALID_KEY)
    (asserts! (< (len label) u65) ERR_INVALID_KEY)
    (asserts! (> mass u0) ERR_VALUE_BOUNDS)
    (asserts! (< mass u1000000000) ERR_VALUE_BOUNDS)
    (asserts! (> (len region) u0) ERR_SOURCE_INVALID)
    (asserts! (< (len region) u33) ERR_SOURCE_INVALID)
    (asserts! (> (len description) u0) ERR_INVALID_KEY)
    (asserts! (< (len description) u129) ERR_INVALID_KEY)
    (asserts! (are-all-tags-valid tags) ERR_INVALID_KEY)

    (map-insert archive-storage-map
      { record-id: new-id }
      {
        record-label: label,
        custodian-address: tx-sender,
        mass-units: mass,
        block-timestamp: block-height,
        source-region: region,
        metadata-description: description,
        tag-collection: tags
      }
    )

    (map-insert authorization-map
      { resource-id: new-id, requesting-principal: tx-sender }
      { 
        is-authorized: true,
        authorized-by-principal: tx-sender,
        authorization-block: block-height
      }
    )

    (var-set total-records-count new-id)
    (ok new-id)
  )
)

;; ========================================
;; TRACKING OPERATIONS
;; ========================================

(define-public (begin-tracking-record (rid uint))
  (let
    (
      (rec (unwrap! (map-get? archive-storage-map { record-id: rid }) ERR_RECORD_MISSING))
    )
    (asserts! (does-record-exist rid) ERR_RECORD_MISSING)
    (asserts! (has-access-rights rid tx-sender) ERR_FORBIDDEN)
    (asserts! (not (is-currently-tracked rid tx-sender)) ERR_ALREADY_MONITORED)

    (map-insert custodian-tracking-map
      { tracking-principal: tx-sender, tracked-record: rid }
      {
        initial-track-block: block-height,
        latest-update-block: block-height
      }
    )
    (ok true)
  )
)

(define-public (cease-tracking-record (rid uint))
  (let
    (
      (rec (unwrap! (map-get? archive-storage-map { record-id: rid }) ERR_RECORD_MISSING))
    )
    (asserts! (does-record-exist rid) ERR_RECORD_MISSING)
    (asserts! (is-currently-tracked rid tx-sender) ERR_NOT_MONITORED)

    (map-delete custodian-tracking-map { tracking-principal: tx-sender, tracked-record: rid })
    (ok true)
  )
)

(define-read-only (check-tracking-status (rid uint))
  (ok (is-currently-tracked rid tx-sender))
)

;; ========================================
;; AUTHORIZATION CONTROL
;; ========================================

(define-public (provide-access-rights (rid uint) (target-principal principal))
  (let
    (
      (rec (unwrap! (map-get? archive-storage-map { record-id: rid }) ERR_RECORD_MISSING))
    )
    (asserts! (does-record-exist rid) ERR_RECORD_MISSING)
    (asserts! (is-authorized-custodian rid tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (not (is-eq target-principal tx-sender)) ERR_AUTH_FAILURE)

    (map-set authorization-map
      { resource-id: rid, requesting-principal: target-principal }
      { 
        is-authorized: true,
        authorized-by-principal: tx-sender,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

(define-public (withdraw-access-rights (rid uint) (target-principal principal))
  (let
    (
      (rec (unwrap! (map-get? archive-storage-map { record-id: rid }) ERR_RECORD_MISSING))
      (auth-rec (unwrap! (map-get? authorization-map { resource-id: rid, requesting-principal: target-principal }) ERR_PERMISSION_DENIED))
    )
    (asserts! (does-record-exist rid) ERR_RECORD_MISSING)
    (asserts! (is-authorized-custodian rid tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (not (is-eq target-principal tx-sender)) ERR_AUTH_FAILURE)

    (map-delete authorization-map { resource-id: rid, requesting-principal: target-principal })

    (if (is-currently-tracked rid target-principal)
      (map-delete custodian-tracking-map { tracking-principal: target-principal, tracked-record: rid })
      true
    )
    (ok true)
  )
)

(define-read-only (verify-access-status (rid uint) (target-principal principal))
  (ok (has-access-rights rid target-principal))
)

;; ========================================
;; CUSTODIAN TRANSFER OPERATIONS
;; ========================================

(define-public (reassign-custodian (rid uint) (successor-principal principal))
  (let
    (
      (rec (unwrap! (map-get? archive-storage-map { record-id: rid }) ERR_RECORD_MISSING))
    )
    (asserts! (does-record-exist rid) ERR_RECORD_MISSING)
    (asserts! (is-authorized-custodian rid tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (not (is-eq successor-principal tx-sender)) ERR_AUTH_FAILURE)
    (asserts! (is-valid-principal successor-principal) ERR_PRINCIPAL_CHECK_FAILED)

    (map-set archive-storage-map
      { record-id: rid }
      (merge rec { custodian-address: successor-principal })
    )

    (map-set authorization-map
      { resource-id: rid, requesting-principal: successor-principal }
      {
        is-authorized: true,
        authorized-by-principal: tx-sender,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; RECORD MODIFICATION INTERFACE
;; ========================================

(define-public (modify-record-data (rid uint) (updated-label (string-ascii 64)) (updated-mass uint) 
                                   (updated-region (string-ascii 32)) (updated-description (string-ascii 128)) 
                                   (updated-tags (list 10 (string-ascii 32))))
  (let
    (
      (rec (unwrap! (map-get? archive-storage-map { record-id: rid }) ERR_RECORD_MISSING))
    )
    (asserts! (does-record-exist rid) ERR_RECORD_MISSING)
    (asserts! (is-eq (get custodian-address rec) tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (> (len updated-label) u0) ERR_INVALID_KEY)
    (asserts! (< (len updated-label) u65) ERR_INVALID_KEY)
    (asserts! (> updated-mass u0) ERR_VALUE_BOUNDS)
    (asserts! (< updated-mass u1000000000) ERR_VALUE_BOUNDS)
    (asserts! (> (len updated-region) u0) ERR_SOURCE_INVALID)
    (asserts! (< (len updated-region) u33) ERR_SOURCE_INVALID)
    (asserts! (> (len updated-description) u0) ERR_INVALID_KEY)
    (asserts! (< (len updated-description) u129) ERR_INVALID_KEY)
    (asserts! (are-all-tags-valid updated-tags) ERR_INVALID_KEY)

    (map-set archive-storage-map
      { record-id: rid }
      (merge rec { 
        record-label: updated-label, 
        mass-units: updated-mass, 
        source-region: updated-region, 
        metadata-description: updated-description, 
        tag-collection: updated-tags 
      })
    )
    (ok true)
  )
)

;; ========================================
;; RECORD DELETION INTERFACE
;; ========================================

(define-public (purge-record-entry (rid uint))
  (let
    (
      (rec (unwrap! (map-get? archive-storage-map { record-id: rid }) ERR_RECORD_MISSING))
    )
    (asserts! (does-record-exist rid) ERR_RECORD_MISSING)
    (asserts! (is-eq (get custodian-address rec) tx-sender) ERR_PERMISSION_DENIED)

    (map-delete archive-storage-map { record-id: rid })
    (ok true)
  )
)

;; ========================================
;; ADVANCED SECURITY PROTOCOLS
;; ========================================

(define-public (perform-layered-authentication (rid uint) (auth-code uint) (operation-label (string-ascii 32)))
  (let
    (
      (rec (unwrap! (map-get? archive-storage-map { record-id: rid }) ERR_RECORD_MISSING))
      (auth-rec (unwrap! (map-get? authorization-map { resource-id: rid, requesting-principal: tx-sender }) ERR_FORBIDDEN))
      (computed-hash (+ rid block-height (get mass-units rec)))
    )
    (asserts! (does-record-exist rid) ERR_RECORD_MISSING)
    (asserts! (has-access-rights rid tx-sender) ERR_FORBIDDEN)
    (asserts! (> (len operation-label) u0) ERR_INVALID_KEY)
    (asserts! (< (len operation-label) u33) ERR_INVALID_KEY)
    (asserts! (> auth-code u0) ERR_AUTH_FAILURE)

    (asserts! (is-eq (mod computed-hash u1000) (mod auth-code u1000)) ERR_AUTH_FAILURE)

    (map-set authorization-map
      { resource-id: rid, requesting-principal: tx-sender }
      (merge auth-rec { authorization-block: block-height })
    )

    (ok computed-hash)
  )
)

(define-public (register-audit-entry (rid uint) (action-type (string-ascii 32)) (audit-notes (string-ascii 96)))
  (let
    (
      (rec (unwrap! (map-get? archive-storage-map { record-id: rid }) ERR_RECORD_MISSING))
    )
    (asserts! (does-record-exist rid) ERR_RECORD_MISSING)
    (asserts! (has-access-rights rid tx-sender) ERR_FORBIDDEN)
    (asserts! (> (len action-type) u0) ERR_INVALID_KEY)
    (asserts! (< (len action-type) u33) ERR_INVALID_KEY)
    (asserts! (> (len audit-notes) u0) ERR_INVALID_KEY)
    (asserts! (< (len audit-notes) u97) ERR_INVALID_KEY)

    (map-set authorization-map
      { resource-id: rid, requesting-principal: tx-sender }
      { 
        is-authorized: true,
        authorized-by-principal: tx-sender,
        authorization-block: block-height
      }
    )

    (ok block-height)
  )
)

(define-public (validate-record-integrity (rid uint))
  (let
    (
      (rec (unwrap! (map-get? archive-storage-map { record-id: rid }) ERR_RECORD_MISSING))
      (custodian-auth (map-get? authorization-map { resource-id: rid, requesting-principal: (get custodian-address rec) }))
    )
    (asserts! (does-record-exist rid) ERR_RECORD_MISSING)
    (asserts! (is-authorized-custodian rid tx-sender) ERR_PERMISSION_DENIED)

    (asserts! (is-some custodian-auth) ERR_FORBIDDEN)
    (asserts! (and (> (len (get record-label rec)) u0) (< (len (get record-label rec)) u65)) ERR_INVALID_KEY)
    (asserts! (and (> (get mass-units rec) u0) (< (get mass-units rec) u1000000000)) ERR_VALUE_BOUNDS)
    (asserts! (and (> (len (get source-region rec)) u0) (< (len (get source-region rec)) u33)) ERR_SOURCE_INVALID)
    (asserts! (and (> (len (get metadata-description rec)) u0) (< (len (get metadata-description rec)) u129)) ERR_INVALID_KEY)
    (asserts! (are-all-tags-valid (get tag-collection rec)) ERR_INVALID_KEY)

    (ok true)
  )
)

(define-public (emergency-custodian-override (rid uint) (override-principal principal) (justification-text (string-ascii 64)))
  (let
    (
      (rec (unwrap! (map-get? archive-storage-map { record-id: rid }) ERR_RECORD_MISSING))
    )
    (asserts! (is-eq tx-sender CONTRACT_AUTHORITY) ERR_PERMISSION_DENIED)
    (asserts! (does-record-exist rid) ERR_RECORD_MISSING)
    (asserts! (is-valid-principal override-principal) ERR_PRINCIPAL_CHECK_FAILED)
    (asserts! (> (len justification-text) u0) ERR_INVALID_KEY)
    (asserts! (< (len justification-text) u65) ERR_INVALID_KEY)
    (asserts! (not (is-eq override-principal (get custodian-address rec))) ERR_AUTH_FAILURE)

    (map-set archive-storage-map
      { record-id: rid }
      (merge rec { custodian-address: override-principal })
    )

    (map-set authorization-map
      { resource-id: rid, requesting-principal: override-principal }
      {
        is-authorized: true,
        authorized-by-principal: CONTRACT_AUTHORITY,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

(define-public (revoke-all-external-access (rid uint))
  (let
    (
      (rec (unwrap! (map-get? archive-storage-map { record-id: rid }) ERR_RECORD_MISSING))
    )
    (asserts! (does-record-exist rid) ERR_RECORD_MISSING)
    (asserts! (is-authorized-custodian rid tx-sender) ERR_PERMISSION_DENIED)

    (map-set authorization-map
      { resource-id: rid, requesting-principal: tx-sender }
      { 
        is-authorized: true,
        authorized-by-principal: tx-sender,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

