(in-package #:image-daemon/tests)

(-> call-with-replacement (symbol function function) *)
(defun call-with-replacement (name replacement function)
  "Call FUNCTION with NAME temporarily replaced, restoring it on every exit."
  (let ((original (symbol-function name)))
    (unwind-protect
         (progn (setf (symbol-function name) replacement) (funcall function))
      (setf (symbol-function name) original))))

(defclass hooked-runtime (daemon-runtime)
  ()
  (:documentation "A runtime with its own request tag and error packet."))

(defmethod daemon-runtime-request-valid-p ((runtime hooked-runtime) request)
  "Accept :CUSTOM-REQUEST frames carrying RUNTIME's token at any protocol version."
  (daemon-request-valid-p request (daemon-runtime-token runtime)
                          :request-tag      ':custom-request
                          :protocol-version nil))

(defmethod daemon-runtime-error-response ((runtime hooked-runtime) condition)
  "Return a fixed packet that tests recognize."
  (declare (ignore runtime condition))
  '(:hook-error :seen t))

(define-condition request-test-serious-condition (serious-condition) ()
  (:documentation "A serious request failure that is not an ERROR."))

(-> test-registry () t)
(defun test-registry ()
  "Exercise ownership, malformed records, reconciliation and compare-and-delete."
  (let* ((root   (merge-pathnames (format nil "daemon-registry-~A/" (daemon-random-nonce))
                                  (uiop:temporary-directory)))
         (path   (daemon-registry-pathname root "session"))
         (record (daemon-registry-record :identifier "session" :token "capability"
                                         :port 12345 :created-at 1)))
    (unwind-protect
         (progn
           (check (null (daemon-registry-read path)) "missing discovery record")
           (call-with-replacement
            'daemon-registry-call-with-lock
            (lambda (pathname function)
              (declare (ignore function))
              (error 'file-error :pathname pathname))
            (lambda ()
              (check (null (daemon-registry-read path))
                     "unavailable registry lock yields no discovery record")
              (check (null (daemon-registry-delete-matching path record))
                     "best-effort deletion tolerates an unavailable lock")
              (check (handler-case
                         (progn
                           (daemon-registry-delete-matching path record :errorp t)
                           nil)
                       (file-error () t))
                     "transactional deletion propagates lock errors")))
           (dolist (bad (list nil '(:localgroup-endpoint :version "wrong")
                              '(:localgroup-endpoint :version)
                              (cons :localgroup-endpoint 7)))
             (check (not (daemon-registry-record-p bad)) "reject malformed record"))
           (expect-failure (lambda () (daemon-registry-pathname root "../escape"))
                           ':registry)
           (daemon-registry-publish path record)
           (check (equal record (daemon-registry-read path)) "publish and discover")
           (check (= (logand #o777 (sb-posix:stat-mode (sb-posix:stat path))) #o600)
                  "private discovery record")
           (check (= (logand #o777 (sb-posix:stat-mode (sb-posix:stat root))) #o700)
                  "private discovery directory")
           (let ((other (copy-list record)))
             (setf (getf (rest other) :token) "other")
             (expect-failure (lambda () (daemon-registry-publish path other)) ':publish)
             (check (not (daemon-registry-delete-matching path other))
                    "compare-and-delete preserves a replacement"))
           (let ((next (copy-list record)))
             (setf (getf (rest next) :port) 23456)
             (daemon-registry-publish path next)
             (check (not (daemon-registry-delete-matching path record))
                    "old endpoint cannot delete successor with same token"))
           (check (= (length (daemon-registry-discover root)) 1) "discover endpoint")
           (dolist (state '(:alive :unknown))
             (call-with-replacement
              'daemon-process-state (lambda (pid) (declare (ignore pid)) state)
              (lambda ()
                (check (zerop (daemon-registry-reconcile root))
                       "preserve live and uncertain endpoints"))))
           (let ((before (daemon-registry-read path)) (raced-p nil))
             (call-with-replacement
              'daemon-process-state
              (lambda (pid)
                (declare (ignore pid))
                (unless raced-p
                  (setf raced-p t)
                  (sexp-store:snapshot-write path record))
                ':dead)
              (lambda ()
                (check (zerop (daemon-registry-reconcile root))
                       "reconciliation preserves replacement written after inspection")))
             (check (not (equal before (daemon-registry-read path)))
                    "replacement retained"))
           (call-with-replacement
            'daemon-process-state (lambda (pid) (declare (ignore pid)) ':dead)
            (lambda ()
              (check (= (daemon-registry-reconcile root) 1) "remove dead endpoint")))
           (check (null (daemon-registry-read path)) "dead endpoint removed"))
      (uiop:delete-directory-tree root :validate t :if-does-not-exist ':ignore))))

(-> test-registry-locking () t)
(defun test-registry-locking ()
  "Ensure registry readers and writers wait for the per-directory lock."
  (let* ((root   (merge-pathnames (format nil "daemon-registry-lock-~A/"
                                          (daemon-random-nonce))
                                  (uiop:temporary-directory)))
         (path   (daemon-registry-pathname root "session"))
         (record (daemon-registry-record :identifier "session" :token "capability"
                                         :port 12345 :created-at 1)))
    (labels ((check-blocked (operation)
               (let ((complete (sb-thread:make-semaphore :count 0))
                     (thread   nil))
                 (unwind-protect
                      (progn
                        (daemon-registry-call-with-lock
                         path
                         (lambda ()
                           (setf thread
                                 (sb-thread:make-thread
                                  (lambda ()
                                    (funcall operation)
                                    (sb-thread:signal-semaphore complete))))
                           (check (not (sb-thread:wait-on-semaphore
                                        complete :timeout 0.05))
                                  "registry operation waits for its lock")))
                        (check (sb-thread:wait-on-semaphore complete :timeout 2)
                               "registry operation completes after lock release"))
                   (when thread
                      (sb-thread:join-thread thread :timeout 2 :default nil))))))
      (unwind-protect
           (progn
             (check-blocked (lambda () (daemon-registry-read path)))
             (check-blocked (lambda () (daemon-registry-publish path record)))
             (check (equal record (daemon-registry-read path))
                    "writer publishes after lock release"))
        (uiop:delete-directory-tree root :validate t :if-does-not-exist ':ignore)))))

(-> test-runtime-lifecycle () t)
(defun test-runtime-lifecycle ()
  "Exercise authentication, successor ownership and blocked request shutdown."
  (let* ((root
          (merge-pathnames (format nil "daemon-runtime-~A/" (daemon-random-nonce))
                           (uiop/stream:temporary-directory)))
         (first          nil)
         (next           nil)
         (blocked        nil)
         (blocked-stream nil)
         (threads        nil))
    (flet ((respond (runtime request &key socket stream)
             (declare (ignore runtime socket))
             (daemon-write-packet stream
                                  (list :ok :operation
                                        (getf (rest request) :operation)))))
      (unwind-protect
          (progn
           (setf first
                   (daemon-runtime-create :directory root :identifier "service" :token
                    "capability" :request-function #'respond))
           (check (null (daemon-registry-discover root)) "create is unpublished")
           (daemon-runtime-start first)
           (check
            (eq
             (first
              (daemon-call (daemon-runtime-port first) (daemon-runtime-token first)
                           ':status))
             ':ok)
            "authenticated callback round trip")
           (check
            (eq (first (daemon-call (daemon-runtime-port first) "wrong" ':status))
                ':error)
            "wrong capability is rejected before dispatch")
           (multiple-value-setq (blocked blocked-stream)
             (daemon-connect (daemon-runtime-port first)))
           (check
            (wait-until
             (lambda ()
               (bordeaux-threads:with-lock-held ((daemon-runtime-lock first))
                 (setf threads (copy-list (daemon-runtime-client-threads first)))))
             2)
            "accepted client blocks awaiting a frame")
           (setf next
                   (daemon-runtime-create :directory root :identifier "service" :token
                    "capability" :request-function #'respond))
           (daemon-runtime-start next)
           (daemon-runtime-stop first)
           (check
            (every (lambda (thread) (not (bordeaux-threads:thread-alive-p thread)))
                   threads)
            "shutdown joins blocked request threads")
           (check
            (equal (daemon-registry-read (daemon-runtime-registry-pathname next))
                   (daemon-runtime-record next))
            "old endpoint stop preserves its successor")
           (daemon-runtime-stop first)
           (daemon-runtime-stop next)
           (check (null (daemon-registry-discover root))
            "stop unpublishes owned record"))
        (when first (daemon-runtime-stop first))
        (when next (daemon-runtime-stop next))
        (when blocked-stream (ignore-errors (close blocked-stream :abort t)))
        (when blocked (ignore-errors (sb-bsd-sockets:socket-close blocked)))
        (uiop/filesystem:delete-directory-tree root :validate t :if-does-not-exist
                                               ':ignore)))))

(-> test-daemon-call-options () null)
(defun test-daemon-call-options ()
  "Test that a custom request tag works without adding a reply deadline."
  (let ((socket            (make-instance 'sb-bsd-sockets:inet-socket
                                          :type ':stream :protocol ':tcp))
        (output            (make-string-output-stream))
        (read-packet       (symbol-function 'daemon-read-packet))
        (timeout           (make-condition 'sb-ext:timeout))
        (expected-deadline '(nil nil nil))
        (stream            nil))
    (flet ((call (input &key timeout-p)
             (setf stream (make-two-way-stream (make-string-input-stream input) output))
             (call-with-replacement
              'daemon-connect (lambda (port) (declare (ignore port)) (values socket stream))
              (lambda ()
                (call-with-replacement
                 'daemon-read-packet
                 (lambda (connection)
                   (check (equal (nthcdr 2 (multiple-value-list (sb-sys:decode-timeout nil)))
                                 expected-deadline)
                          "the response read uses exactly the caller deadline")
                   (if timeout-p (error timeout) (funcall read-packet connection)))
                 (lambda ()
                   (daemon-call 0 "capability" ':status :arguments '(:detail t)
                                :request-tag ':custom-request :response-deadline-p nil)))))))
      (unwind-protect
           (let ((*daemon-connect-timeout-seconds* 5))
             (check (equal (call (daemon-packet-string '(:ok))) '(:ok))
                    "a custom-tagged call returns its reply")
             (check (equal (daemon-read-packet
                            (make-string-input-stream (get-output-stream-string output)))
                           (list :custom-request :version image-daemon:*daemon-protocol-version*
                                 :token "capability" :operation ':status :arguments '(:detail t)))
                    "the request carries the selected tag and operation arguments")
             (expect-failure (lambda () (call "")) ':status)
             (sb-sys:with-deadline (:seconds 60)
               (setf expected-deadline (nthcdr 2 (multiple-value-list (sb-sys:decode-timeout nil))))
               (check (eq (handler-case (call "" :timeout-p t)
                            (sb-ext:timeout (condition) condition))
                          timeout)
                      "a timeout in the response read propagates unchanged"))
             (check (not (open-stream-p stream)) "a failed response read closes the stream"))
        (sb-bsd-sockets:socket-close socket))))
  nil)

(-> test-runtime-ephemeral-and-hooks () t)
(defun test-runtime-ephemeral-and-hooks ()
  "Exercise unpublished lifecycle and customizable protocol hooks."
  (let ((runtime nil)
        (root    (merge-pathnames (format nil "daemon-ephemeral-~A/" (daemon-random-nonce))
                                  (uiop/stream:temporary-directory))))
    (labels ((respond (runtime request &key socket stream)
               (declare (ignore runtime socket))
               (case (getf (rest request) :operation)
                 (:explode
                  (daemon-fail :message "dispatch failed" :operation ':dispatch))
                 (:serious-failure
                  (error 'request-test-serious-condition))
                 (otherwise
                  (daemon-write-packet stream '(:ok :hook t)))))

             (call (request)
               (multiple-value-bind (socket stream)
                   (daemon-connect (daemon-runtime-port runtime))
                 (declare (ignore socket))
                 (unwind-protect
                      (progn
                        (daemon-write-packet stream request)
                        (daemon-read-packet stream))
                   (ignore-errors (close stream))))))
      (unwind-protect
           (progn
             (setf runtime
                   (daemon-runtime-create
                    :directory root :publish-p nil :token "capability"
                    :request-function #'respond :class 'hooked-runtime))
             (check (and (null (daemon-runtime-identifier runtime))
                         (null (daemon-runtime-registry-pathname runtime))
                         (null (daemon-runtime-publish-p runtime))
                         (not (probe-file root)))
                    "ephemeral runtimes do not require registry metadata")
             (daemon-runtime-start runtime)
             (check (equal (call '(:custom-request :version 999
                                   :token "capability" :operation :status))
                           '(:ok :hook t))
                    "custom request validation accepts a versionless protocol")
             (check (equal (call '(:custom-request :version 999
                                   :token "wrong" :operation :status))
                           '(:hook-error :seen t))
                    "custom error responses handle authentication rejection")
             (check (equal (call '(:wrong-request :version 999
                                   :token "capability" :operation :status))
                           '(:hook-error :seen t))
                    "custom error responses handle malformed request tags")
             (check (equal (call '(:custom-request :version 999
                                   :token "capability" :operation 7))
                           '(:hook-error :seen t))
                    "custom validation still requires keyword operations")
             (check (equal (call '(:custom-request :version 999
                                   :token "capability" :operation :explode))
                           '(:hook-error :seen t))
                    "custom error responses handle callback failures")
             (check (equal (call '(:custom-request :version 999
                                   :token "capability" :operation :serious-failure))
                           '(:hook-error :seen t))
                    "the error response handles a serious request failure")
             (check (equal (call '(:custom-request :version 999
                                   :token "capability" :operation :status))
                           '(:ok :hook t))
                    "the listener serves the next request")
             (check (daemon-request-valid-p
                     '(:custom-request :version 999 :token "capability"
                       :operation :status)
                     "capability" :request-tag ':custom-request
                     :protocol-version         nil)
                    "NIL protocol version skips only version validation")
             (check (not (daemon-request-valid-p
                          '(:custom-request :version 999 :token "wrong"
                            :operation :status)
                          "capability" :request-tag ':custom-request
                          :protocol-version         nil))
                    "versionless validation still checks the capability")
             (check (not (daemon-request-valid-p
                          '(:custom-request :version 999 :token "capability")
                          "capability" :request-tag ':custom-request
                          :protocol-version         nil))
                    "versionless validation still checks the operation")
             (daemon-runtime-stop runtime)
             (setf runtime nil)
             (check (not (probe-file root))
                    "stopping an ephemeral runtime does not create a registry directory"))
        (when runtime (daemon-runtime-stop runtime))
        (uiop/filesystem:delete-directory-tree root :validate     t
                                               :if-does-not-exist ':ignore)))))

(-> test-runtime-ephemeral-failures () t)
(defun test-runtime-ephemeral-failures ()
  "Exercise registry-free startup failure and retryable stop ownership."
  (let ((runtime nil))
    (labels ((without-registry (names function)
               (if names
                   (call-with-replacement
                    (first names)
                    (lambda (&rest arguments)
                      (declare (ignore arguments))
                      (error "An ephemeral runtime accessed the registry."))
                    (lambda () (without-registry (rest names) function)))
                   (funcall function)))

             (respond (runtime request &key socket stream)
               (declare (ignore runtime request socket stream))))
      (without-registry
       '(daemon-registry-reconcile daemon-registry-pathname
         daemon-registry-publish daemon-registry-delete-matching)
       (lambda ()
         (unwind-protect
              (progn
                (setf runtime (daemon-runtime-create :publish-p        nil
                                                     :request-function #'respond))
                (call-with-replacement
                 'bordeaux-threads:make-thread
                 (lambda (&rest arguments)
                   (declare (ignore arguments))
                   (daemon-fail :message "Injected startup failure." :operation ':start))
                 (lambda ()
                   (expect-failure (lambda () (daemon-runtime-start runtime)) ':start)))
                (check (and (null (daemon-runtime-server-thread runtime))
                            (daemon-runtime-listener runtime))
                       "failed startup retains the listener for explicit cleanup")
                (daemon-runtime-stop runtime)
                (setf runtime (daemon-runtime-create :publish-p        nil
                                                     :request-function #'respond))
                (daemon-runtime-start runtime)
                (let ((listener    (daemon-runtime-listener runtime))
                      (server      (daemon-runtime-server-thread runtime))
                      (stop-thread (symbol-function 'daemon-stop-thread))
                      (fail-p      t))
                  (call-with-replacement
                   'daemon-stop-thread
                   (lambda (thread)
                     (if fail-p
                         (progn
                           (setf fail-p nil)
                           (daemon-fail :message   "Injected reap failure."
                                        :operation ':stop-thread))
                         (funcall stop-thread thread)))
                   (lambda ()
                     (expect-failure (lambda () (daemon-runtime-stop runtime)) ':stop)
                     (check (and (daemon-runtime-stopping-p runtime)
                                 (null (daemon-runtime-listener runtime))
                                 (minusp (sb-bsd-sockets:socket-file-descriptor listener))
                                 (eq (daemon-runtime-server-thread runtime) server))
                            "failed stop retains the failed reap after independent listener close")
                     (daemon-runtime-stop runtime)))
                  (check (and (null (daemon-runtime-listener runtime))
                              (null (daemon-runtime-server-thread runtime))
                              (not (bordeaux-threads:thread-alive-p server)))
                         "retry stops and releases the owned transport")))
           (when runtime
             (daemon-runtime-stop runtime))))))))

(-> test-runtime-start-rollback () t)
(defun test-runtime-start-rollback ()
  "Exercise publication rollback when server startup fails."
  (let* ((root     (merge-pathnames (format nil "daemon-rollback-~A/" (daemon-random-nonce))
                                    (uiop/stream:temporary-directory)))
         (runtime  nil)
         (failed-p nil))
    (unwind-protect
         (progn
           (setf runtime
                 (daemon-runtime-create
                  :directory root :identifier "rollback" :token "capability"
                  :request-function (lambda (runtime request &key socket stream)
                                      (declare (ignore runtime request socket stream)))))
           (call-with-replacement
            'bordeaux-threads:make-thread
            (lambda (&rest arguments)
              (declare (ignore arguments))
              (error "thread startup failed"))
            (lambda ()
              (handler-case
                  (daemon-runtime-start runtime)
                (error () (setf failed-p t)))))
           (check failed-p "server startup failure is reported")
           (check (and (null (daemon-runtime-server-thread runtime))
                       (null (daemon-registry-read
                              (daemon-runtime-registry-pathname runtime))))
                  "failed startup rolls back its registry publication"))
      (when runtime (daemon-runtime-stop runtime))
      (uiop/filesystem:delete-directory-tree root :validate     t
                                             :if-does-not-exist ':ignore))))

(-> test-relay-authority () t)
(defun test-relay-authority ()
  "Exercise exclusive control, observer rejection and takeover authority."
  (let ((relay      (relay-create))
        (controller (make-instance 'attachment :socket nil :stream (make-broadcast-stream)
                                              :mode ':control))
        (observer   (make-instance 'attachment :socket nil :stream (make-broadcast-stream)
                                              :mode ':read-only))
        (next       (make-instance 'attachment :socket nil :stream (make-broadcast-stream)
                                              :mode ':take-over)))
    (unwind-protect
         (progn
           (transport-start relay)
           (relay-attach relay controller :rows 24 :columns 80 :session-id "authority")
           (expect-failure
            (lambda () (relay-attach relay controller :rows 24 :columns 80)) ':attach)
           (relay-attach relay observer :rows 10 :columns 20 :session-id "authority")
           (check (not (relay-enqueue-event relay observer #\x)) "observer cannot submit input")
           (check (and (= (transport-rows relay) 24) (= (transport-columns relay) 80))
                  "observer cannot change controlling geometry")
           (relay-attach relay next :rows 30 :columns 90 :session-id "authority")
           (check (and (attachment-closed-p controller)
                       (not (relay-enqueue-event relay controller #\x))
                       (relay-enqueue-event relay next #\y)
                       (eql (transport-read-event relay) #\y))
                  "takeover revokes old authority and accepts replacement input")
           (check (not (relay-detach relay controller)) "old detach does not release new controller")
           (check (relay-detach relay next) "new controller can detach"))
      (transport-stop relay)
      (mapc #'attachment-close (list controller observer next)))))

(-> test-runtime-attachment-cleanup () t)
(defun test-runtime-attachment-cleanup ()
  "Exercise detach cleanup followed immediately by another authenticated request."
  (let* ((root           (merge-pathnames (format nil "daemon-cleanup-~A/" (daemon-random-nonce))
                                          (uiop:temporary-directory)))
         (runtime        nil)
         (retired-socket nil)
         (retired-stream nil)
         (late-shutdowns 0)
         (shutdown       (symbol-function 'sb-bsd-sockets:socket-shutdown)))
    (labels ((respond (runtime request &key socket stream)
               (declare (ignore runtime))
               (if (eq (getf (rest request) :operation) ':detach)
                   (progn
                     (setf retired-socket socket retired-stream stream)
                     (attachment-close
                      (make-instance 'attachment :socket socket :stream stream
                                                 :mode ':read-only)))
                   (daemon-write-packet stream '(:ok))))

             (shutdown-socket (socket &key direction)
               (if (and (eq socket retired-socket)
                        retired-stream (not (open-stream-p retired-stream)))
                   (incf late-shutdowns)
                   (funcall shutdown socket :direction direction))))
      (unwind-protect
           (progn
             (setf runtime (daemon-runtime-create :directory root :identifier "cleanup"
                                                  :token            "capability"
                                                  :request-function #'respond))
             (daemon-runtime-start runtime)
             (call-with-replacement
              'sb-bsd-sockets:socket-shutdown #'shutdown-socket
              (lambda ()
                (handler-case
                    (daemon-call (daemon-runtime-port runtime) "capability" ':detach)
                  (daemon-error () nil))
                (check (and retired-stream (not (open-stream-p retired-stream)))
                       "detach callback closes the transferred stream")
                (check (wait-until
                        (lambda ()
                          (bordeaux-threads:with-lock-held ((daemon-runtime-lock runtime))
                            (null (daemon-runtime-client-threads runtime))))
                        2)
                       "request cleanup unregisters the detached transport")
                (check (zerop late-shutdowns)
                       "runtime cleanup never shuts down a retired descriptor")
                (check (eq (first (daemon-call (daemon-runtime-port runtime)
                                               "capability" ':status)) ':ok)
                       "the next authenticated connection completes"))))
        (when runtime (daemon-runtime-stop runtime))
        (uiop/filesystem:delete-directory-tree root :validate     t
                                               :if-does-not-exist ':ignore)))))

(-> test-relay-deferred-revocation () t)
(defun test-relay-deferred-revocation ()
  "Exercise default and deferred takeover over runtime-owned sockets."
  (dolist (defer-p '(nil t))
    (let ((relay (relay-create)) (runtime nil) (clients nil) (original nil)
          (deferred-open-p nil) (failures nil))
      (labels ((respond (owner request &key socket stream)
                 "Serve one persistent attachment with the selected cleanup policy."
                 (let* ((mode       (getf (getf (rest request) :arguments) :mode))
                        (attachment (attachment-create socket stream mode))
                        (replaced   nil))
                   (when (eq mode ':control) (setf original attachment))
                   (unwind-protect
                        (progn
                          (if defer-p
                              (bordeaux-threads:with-lock-held ((daemon-runtime-lock owner))
                                (multiple-value-bind (attached-p direct-p previous)
                                    (relay-attach relay attachment :rows 24 :columns 80
                                                  :defer-revocation-p t)
                                  (declare (ignore direct-p))
                                  (unless attached-p (error "Attachment refused"))
                                  (setf replaced previous)
                                  (when replaced
                                    (setf deferred-open-p (not (attachment-closed-p replaced))))))
                              (relay-attach relay attachment :rows 24 :columns 80))
                          (when replaced
                            (attachment-finish replaced '(:revoked)))
                          (image-daemon:relay-read-attachment relay attachment))
                     (relay-detach relay attachment)
                     (attachment-close attachment))))

               (connect (mode)
                 "Open an authenticated attachment and read its handshake."
                 (multiple-value-bind (socket stream)
                     (daemon-connect (daemon-runtime-port runtime))
                   (push (cons socket stream) clients)
                   (daemon-write-packet
                    stream (list :localgroup-request :version image-daemon:*daemon-protocol-version*
                                 :token "takeover" :operation ':attach
                                 :arguments          (list :mode mode)))
                   (check (eq (first (daemon-read-response stream ':attach)) ':attached)
                          "the controlling client receives its handshake")
                   stream)))
        (unwind-protect
             (progn
               (setf runtime (daemon-runtime-create
                              :publish-p nil :token "takeover" :request-function #'respond
                              :error-function (lambda (condition) (push condition failures))))
               (transport-start relay)
               (daemon-runtime-start runtime)
               (let ((old-stream  (connect ':control))
                     (next-stream (connect ':take-over)))
                 (daemon-write-packet next-stream '(:event #\y))
                 (check (eql (sb-sys:with-deadline (:seconds 2) (transport-read-event relay)) #\y)
                        "replacement input is served after takeover cleanup")
                 (check (attachment-closed-p original)
                        "takeover closes the replaced attachment")
                 (check (eq deferred-open-p defer-p)
                        "deferred revocation returns a live old controller before lock release")
                 (when defer-p
                   (check (eq (first (daemon-read-response old-stream ':attach)) ':revoked)
                          "cleanup outside the runtime lock delivers revocation"))
                 (check (null failures) "takeover never recursively acquires the runtime lock")
                 (daemon-write-packet next-stream '(:detach))))
          (dolist (client clients)
            ; mallet:suppress no-ignore-errors -- peers may already be revoked
            (ignore-errors (close (rest client) :abort t))
            ; mallet:suppress no-ignore-errors -- stream closure may have closed its socket
            (ignore-errors (sb-bsd-sockets:socket-close (first client))))
          (when runtime (daemon-runtime-stop runtime))
          (transport-stop relay)))))
  t)

(defclass binary-runtime (daemon-runtime)
  ()
  (:documentation "A runtime for a single-octet test protocol."))

(defmethod image-daemon:daemon-runtime-serve-connection ((runtime binary-runtime) socket)
  "Reply to the test command on SOCKET. Command 1 waits for the client after replying."
  (let* ((stream  (bordeaux-threads:with-lock-held ((daemon-runtime-lock runtime))
                    (sb-bsd-sockets:socket-make-stream
                     socket :input t :output t :element-type '(unsigned-byte 8)
                     :buffering ':none)))
         (command (read-byte stream nil)))
    (case command
      (#xff
       (error 'request-test-serious-condition))
      ((0 1)
       (write-byte #xfe stream)
       (finish-output stream)
       (when (= command 1)
         (read-byte stream nil))))))

(-> test-runtime-binary-connection () t)
(defun test-runtime-binary-connection ()
  "Test that binary dispatch supports replies, contains failures and releases clients on stop."
  (let ((runtime (daemon-runtime-create :publish-p        nil
                                        :class            'binary-runtime
                                        :request-function (constantly nil))))
    (labels ((call (command receive)
               "Send COMMAND to RUNTIME and call RECEIVE with the binary stream."
               (let ((socket (make-instance 'sb-bsd-sockets:inet-socket
                                            :type ':stream :protocol ':tcp)))
                 (unwind-protect
                      (progn
                        (sb-bsd-sockets:socket-connect
                         socket (sb-bsd-sockets:make-inet-address "127.0.0.1")
                         (daemon-runtime-port runtime))
                        (let ((stream (sb-bsd-sockets:socket-make-stream
                                       socket :input t :output t
                                       :element-type '(unsigned-byte 8) :buffering ':none)))
                          (write-byte command stream)
                          (finish-output stream)
                          (unless (= command 1)
                            (sb-bsd-sockets:socket-shutdown socket :direction ':output))
                          (funcall receive stream)))
                   (sb-bsd-sockets:socket-close socket :abort t)))))
      (unwind-protect
           (progn
             (daemon-runtime-start runtime)
             (call #xff (lambda (stream)
                          (check (eq (read-byte stream nil ':eof) ':eof)
                                 "a failed binary request closes without a Lisp error packet")))
             (call 0 (lambda (stream)
                       (check (eql (read-byte stream nil) #xfe)
                              "the next binary request receives a reply")))
             (call 1 (lambda (stream)
                       (check (eql (read-byte stream nil) #xfe)
                              "the binary client is admitted before stop")
                       (daemon-runtime-stop runtime)
                       (check (eq (read-byte stream nil ':eof) ':eof)
                              "stop closes the admitted binary connection")))
             (check (and (null (image-daemon:daemon-runtime-client-sockets runtime))
                         (null (daemon-runtime-client-threads runtime)))
                    "stop releases binary sockets and workers"))
        (daemon-runtime-stop runtime))))
  t)
