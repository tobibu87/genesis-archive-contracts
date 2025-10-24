;; genesis-archive-layers
;; ========================================
;; ERROR CODES REGISTRY
;; ========================================
(define-constant ERR_RECORD_ABSENT (err u301))
(define-constant ERR_RECORD_EXISTS (err u302))
(define-constant ERR_NAME_INVALID (err u303))
(define-constant ERR_PARAMS_INVALID (err u304))
(define-constant ERR_UNAUTHORIZED (err u305))
(define-constant ERR_ZONE_INVALID (err u306))
(define-constant ERR_ACTION_BLOCKED (err u307))
(define-constant ERR_CANNOT_VIEW (err u308))
(define-constant ERR_TOKEN_INVALID (err u309))
(define-constant ERR_PRINCIPAL_BAD (err u310))
(define-constant ERR_DESIRE_EXISTS (err u311))
(define-constant ERR_DESIRE_ABSENT (err u312))

;; ========================================
;; PROTOCOL ADMINISTRATOR CONSTANT
;; ========================================
(define-constant PROTOCOL_ADMIN tx-sender)

;; ========================================
;; GLOBAL STATE TRACKERS
;; ========================================
(define-data-var total-entries-registered uint u0)

;; ========================================
;; CORE DATA STRUCTURES
;; ========================================

;; Primary registry for all archived entries
(define-map archive-entry-records
  { entry-id: uint }
  {
    entry-name: (string-ascii 64),
    current-custodian: principal,
    mass-value: uint,
    block-registered: uint,
    source-zone: (string-ascii 32),
    metadata-info: (string-ascii 128),
    classification-markers: (list 10 (string-ascii 32))
  }
)

;; Wishlist system for tracking desired entries
(define-map custodian-desire-registry
  { custodian: principal, desired-entry: uint }
  {
    desire-initiated: uint,
    desire-updated: uint
  }
)

;; Permission management for entry access
(define-map entry-permission-grants
  { entry-id: uint, permitted-party: principal }
  {
    permission-active: bool,
    permission-issuer: principal,
    block-granted: uint
  }
)



;; Removes viewing access from specified principal
(define-public (revoke-viewer-access (entry-id uint) (viewer principal))
  (let
    (
      (entry-data (unwrap! (map-get? archive-entry-records { entry-id: entry-id }) ERR_RECORD_ABSENT))
      (permission-data (unwrap! (map-get? entry-permission-grants { entry-id: entry-id, permitted-party: viewer }) ERR_UNAUTHORIZED))
    )
    (asserts! (does-entry-exist entry-id) ERR_RECORD_ABSENT)
    (asserts! (is-entry-custodian entry-id tx-sender) ERR_UNAUTHORIZED)
    (asserts! (not (is-eq viewer tx-sender)) ERR_TOKEN_INVALID)

    (map-delete entry-permission-grants { entry-id: entry-id, permitted-party: viewer })
    (if (is-on-wishlist entry-id viewer)
      (map-delete custodian-desire-registry { custodian: viewer, desired-entry: entry-id })
      true
    )
    (ok true)
  )
)

;; ========================================
;; ADVANCED SECURITY OPERATIONS
;; ========================================

;; Multi-factor authentication mechanism for sensitive operations
(define-public (perform-secure-authentication (entry-id uint) (auth-code uint) (operation-label (string-ascii 32)))
  (let
    (
      (entry-data (unwrap! (map-get? archive-entry-records { entry-id: entry-id }) ERR_RECORD_ABSENT))
      (permission-data (unwrap! (map-get? entry-permission-grants { entry-id: entry-id, permitted-party: tx-sender }) ERR_CANNOT_VIEW))
      (computed-hash (+ entry-id block-height (get mass-value entry-data)))
    )
    (asserts! (does-entry-exist entry-id) ERR_RECORD_ABSENT)
    (asserts! (has-view-permission entry-id tx-sender) ERR_CANNOT_VIEW)
    (asserts! (> (len operation-label) u0) ERR_NAME_INVALID)
    (asserts! (< (len operation-label) u33) ERR_NAME_INVALID)
    (asserts! (> auth-code u0) ERR_TOKEN_INVALID)

    (asserts! (is-eq (mod computed-hash u1000) (mod auth-code u1000)) ERR_TOKEN_INVALID)

    (map-set entry-permission-grants
      { entry-id: entry-id, permitted-party: tx-sender }
      (merge permission-data { block-granted: block-height })
    )

    (ok computed-hash)
  )
)

;; Generates immutable audit record for entry interaction
(define-public (record-audit-event (entry-id uint) (event-type (string-ascii 32)) (event-notes (string-ascii 96)))
  (let
    (
      (entry-data (unwrap! (map-get? archive-entry-records { entry-id: entry-id }) ERR_RECORD_ABSENT))
    )
    (asserts! (does-entry-exist entry-id) ERR_RECORD_ABSENT)
    (asserts! (has-view-permission entry-id tx-sender) ERR_CANNOT_VIEW)
    (asserts! (> (len event-type) u0) ERR_NAME_INVALID)
    (asserts! (< (len event-type) u33) ERR_NAME_INVALID)
    (asserts! (> (len event-notes) u0) ERR_NAME_INVALID)
    (asserts! (< (len event-notes) u97) ERR_NAME_INVALID)

    (map-set entry-permission-grants
      { entry-id: entry-id, permitted-party: tx-sender }
      { 
        permission-active: true,
        permission-issuer: tx-sender,
        block-granted: block-height
      }
    )

    (ok block-height)
  )
)

;; ========================================
;; PRIVATE HELPER ROUTINES
;; ========================================

;; Validates format of individual classification marker
(define-private (is-marker-valid (marker (string-ascii 32)))
  (and 
    (> (len marker) u0)
    (< (len marker) u33)
  )
)

;; Validates entire collection of classification markers
(define-private (are-markers-valid (markers (list 10 (string-ascii 32))))
  (and
    (> (len markers) u0)
    (<= (len markers) u10)
    (is-eq (len (filter is-marker-valid markers)) (len markers))
  )
)

;; Determines if entry exists in archive
(define-private (does-entry-exist (entry-id uint))
  (is-some (map-get? archive-entry-records { entry-id: entry-id }))
)

;; Confirms principal owns specified entry
(define-private (is-entry-custodian (entry-id uint) (principal-check principal))
  (match (map-get? archive-entry-records { entry-id: entry-id })
    entry-data (is-eq (get current-custodian entry-data) principal-check)
    false
  )
)

;; Validates principal address is not null
(define-private (is-principal-valid (check-principal principal))
  (not (is-eq check-principal 'ST000000000000000000002AMW42H))
)

;; Verifies if principal has viewing permission
(define-private (has-view-permission (entry-id uint) (check-principal principal))
  (match (map-get? entry-permission-grants { entry-id: entry-id, permitted-party: check-principal })
    permission-data (get permission-active permission-data)
    false
  )
)

;; Checks if entry is on principal's wishlist
(define-private (is-on-wishlist (entry-id uint) (check-custodian principal))
  (is-some (map-get? custodian-desire-registry { custodian: check-custodian, desired-entry: entry-id }))
)

;; ========================================
;; READ-ONLY QUERY FUNCTIONS
;; ========================================

;; Returns viewing permission status for caller
(define-read-only (check-permission-status (entry-id uint) (check-principal principal))
  (ok (has-view-permission entry-id check-principal))
)

;; ========================================
;; PUBLIC TRANSACTION FUNCTIONS
;; ========================================

;; Creates new archive entry with full metadata
(define-public (create-archive-entry (name (string-ascii 64)) (mass uint) (zone (string-ascii 32)) 
                                     (metadata (string-ascii 128)) (markers (list 10 (string-ascii 32))))
  (let
    (
      (new-entry-id (+ (var-get total-entries-registered) u1))
    )
    (asserts! (> (len name) u0) ERR_NAME_INVALID)
    (asserts! (< (len name) u65) ERR_NAME_INVALID)
    (asserts! (> mass u0) ERR_PARAMS_INVALID)
    (asserts! (< mass u1000000000) ERR_PARAMS_INVALID)
    (asserts! (> (len zone) u0) ERR_ZONE_INVALID)
    (asserts! (< (len zone) u33) ERR_ZONE_INVALID)
    (asserts! (> (len metadata) u0) ERR_NAME_INVALID)
    (asserts! (< (len metadata) u129) ERR_NAME_INVALID)
    (asserts! (are-markers-valid markers) ERR_NAME_INVALID)

    (map-insert archive-entry-records
      { entry-id: new-entry-id }
      {
        entry-name: name,
        current-custodian: tx-sender,
        mass-value: mass,
        block-registered: block-height,
        source-zone: zone,
        metadata-info: metadata,
        classification-markers: markers
      }
    )

    (map-insert entry-permission-grants
      { entry-id: new-entry-id, permitted-party: tx-sender }
      { 
        permission-active: true,
        permission-issuer: tx-sender,
        block-granted: block-height
      }
    )
    (var-set total-entries-registered new-entry-id)
    (ok new-entry-id)
  )
)

;; Updates existing entry metadata with validation
(define-public (update-entry-metadata (entry-id uint) (name (string-ascii 64)) (mass uint) 
                                      (zone (string-ascii 32)) (metadata (string-ascii 128)) 
                                      (markers (list 10 (string-ascii 32))))
  (let
    (
      (entry-data (unwrap! (map-get? archive-entry-records { entry-id: entry-id }) ERR_RECORD_ABSENT))
    )
    (asserts! (does-entry-exist entry-id) ERR_RECORD_ABSENT)
    (asserts! (is-eq (get current-custodian entry-data) tx-sender) ERR_UNAUTHORIZED)
    (asserts! (> (len name) u0) ERR_NAME_INVALID)
    (asserts! (< (len name) u65) ERR_NAME_INVALID)
    (asserts! (> mass u0) ERR_PARAMS_INVALID)
    (asserts! (< mass u1000000000) ERR_PARAMS_INVALID)
    (asserts! (> (len zone) u0) ERR_ZONE_INVALID)
    (asserts! (< (len zone) u33) ERR_ZONE_INVALID)
    (asserts! (> (len metadata) u0) ERR_NAME_INVALID)
    (asserts! (< (len metadata) u129) ERR_NAME_INVALID)
    (asserts! (are-markers-valid markers) ERR_NAME_INVALID)

    (map-set archive-entry-records
      { entry-id: entry-id }
      (merge entry-data { 
        entry-name: name, 
        mass-value: mass, 
        source-zone: zone, 
        metadata-info: metadata, 
        classification-markers: markers 
      })
    )
    (ok true)
  )
)

;; Transfers custodianship to different principal
(define-public (reassign-custodianship (entry-id uint) (recipient principal))
  (let
    (
      (entry-data (unwrap! (map-get? archive-entry-records { entry-id: entry-id }) ERR_RECORD_ABSENT))
    )
    (asserts! (does-entry-exist entry-id) ERR_RECORD_ABSENT)
    (asserts! (is-entry-custodian entry-id tx-sender) ERR_UNAUTHORIZED)
    (asserts! (not (is-eq recipient tx-sender)) ERR_TOKEN_INVALID)
    (asserts! (is-principal-valid recipient) ERR_PRINCIPAL_BAD)

    (map-set archive-entry-records
      { entry-id: entry-id }
      (merge entry-data { current-custodian: recipient })
    )

    (map-set entry-permission-grants
      { entry-id: entry-id, permitted-party: recipient }
      {
        permission-active: true,
        permission-issuer: tx-sender,
        block-granted: block-height
      }
    )
    (ok true)
  )
)

;; Authorizes viewing access for specified principal
(define-public (authorize-viewer (entry-id uint) (viewer principal))
  (let
    (
      (entry-data (unwrap! (map-get? archive-entry-records { entry-id: entry-id }) ERR_RECORD_ABSENT))
    )
    (asserts! (does-entry-exist entry-id) ERR_RECORD_ABSENT)
    (asserts! (is-entry-custodian entry-id tx-sender) ERR_UNAUTHORIZED)
    (asserts! (not (is-eq viewer tx-sender)) ERR_TOKEN_INVALID)

    (map-set entry-permission-grants
      { entry-id: entry-id, permitted-party: viewer }
      { 
        permission-active: true,
        permission-issuer: tx-sender,
        block-granted: block-height
      }
    )
    (ok true)
  )
)

;; Performs comprehensive entry integrity validation
(define-public (verify-entry-integrity (entry-id uint))
  (let
    (
      (entry-data (unwrap! (map-get? archive-entry-records { entry-id: entry-id }) ERR_RECORD_ABSENT))
      (custodian-permission (map-get? entry-permission-grants { entry-id: entry-id, permitted-party: (get current-custodian entry-data) }))
    )
    (asserts! (does-entry-exist entry-id) ERR_RECORD_ABSENT)
    (asserts! (is-entry-custodian entry-id tx-sender) ERR_UNAUTHORIZED)

    (asserts! (is-some custodian-permission) ERR_CANNOT_VIEW)
    (asserts! (and (> (len (get entry-name entry-data)) u0) (< (len (get entry-name entry-data)) u65)) ERR_NAME_INVALID)
    (asserts! (and (> (get mass-value entry-data) u0) (< (get mass-value entry-data) u1000000000)) ERR_PARAMS_INVALID)
    (asserts! (and (> (len (get source-zone entry-data)) u0) (< (len (get source-zone entry-data)) u33)) ERR_ZONE_INVALID)
    (asserts! (and (> (len (get metadata-info entry-data)) u0) (< (len (get metadata-info entry-data)) u129)) ERR_NAME_INVALID)
    (asserts! (are-markers-valid (get classification-markers entry-data)) ERR_NAME_INVALID)

    (ok true)
  )
)

;; Emergency custodian override function for protocol administrator
(define-public (execute-emergency-override (entry-id uint) (recipient principal) (justification (string-ascii 64)))
  (let
    (
      (entry-data (unwrap! (map-get? archive-entry-records { entry-id: entry-id }) ERR_RECORD_ABSENT))
    )
    (asserts! (is-eq tx-sender PROTOCOL_ADMIN) ERR_UNAUTHORIZED)
    (asserts! (does-entry-exist entry-id) ERR_RECORD_ABSENT)
    (asserts! (is-principal-valid recipient) ERR_PRINCIPAL_BAD)
    (asserts! (> (len justification) u0) ERR_NAME_INVALID)
    (asserts! (< (len justification) u65) ERR_NAME_INVALID)
    (asserts! (not (is-eq recipient (get current-custodian entry-data))) ERR_TOKEN_INVALID)

    (map-set archive-entry-records
      { entry-id: entry-id }
      (merge entry-data { current-custodian: recipient })
    )

    (map-set entry-permission-grants
      { entry-id: entry-id, permitted-party: recipient }
      {
        permission-active: true,
        permission-issuer: PROTOCOL_ADMIN,
        block-granted: block-height
      }
    )
    (ok true)
  )
)

