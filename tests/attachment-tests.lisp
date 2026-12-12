(in-package #:image-daemon/tests)

(-> wait-until (function real) boolean)
(defun wait-until (predicate timeout)
  "Wait boundedly for PREDICATE."
  (loop with deadline = (+ (get-internal-real-time)
                           (* timeout internal-time-units-per-second))
        when (funcall predicate) return t
        when (> (get-internal-real-time) deadline) return nil
        do (sleep 0.005)))

(-> call-with-replacements (list function) *)
(defun call-with-replacements (replacements function)
  "Run FUNCTION with bounded, serial function replacements."
  (if (null replacements)
      (funcall function)
      (call-with-replacement (first (first replacements)) (second (first replacements))
                             (lambda () (call-with-replacements (rest replacements) function)))))

(defclass detaching-observer (attachment)
  ((relay :initarg :relay :reader observer-relay :documentation "Relay owning this observer.")
   (released-p :initform nil :accessor observer-released-p :documentation "Whether release ran."))
  (:default-initargs :mode ':read-only)
  (:documentation "A deferred observer with host-managed membership and no writer."))

(defmethod attachment-release-transport ((observer detaching-observer))
  "Remove OBSERVER from its host, acquiring the relay lock."
  (relay-detach (observer-relay observer) observer)
  (setf (observer-released-p observer) t)
  nil)

(-> test-relay-overflow () t)
(defun test-relay-overflow ()
  "Exercise reentrant membership cleanup on failed admission and live overflow."
  (let* ((relay   (relay-create))
         (failed  (make-instance 'detaching-observer :relay relay))
         (healthy (make-instance 'detaching-observer :relay relay))
         (slow    (make-instance 'detaching-observer :relay relay)))
    (let ((*attachment-queue-character-limit* 1))
      (check (and (not (relay-attach relay failed)) (observer-released-p failed))
             "handshake overflow releases the observer without holding the relay lock"))
    (relay-attach relay healthy)
    (relay-attach relay slow)
    (structlisp:deque-clear (attachment-queue healthy))
    (let ((*attachment-queue-character-limit* 64))
      (transport-write relay "hello"))
    (check (and (observer-released-p slow) (equal (relay-observers relay) (list healthy)))
           "a full observer can detach on release")
    (check (equal (daemon-read-packet
                   (make-string-input-stream (structlisp:deque-pop-front (attachment-queue healthy))))
                  '(:output "hello"))
           "live output reaches the healthy observer after a peer overflows"))
  t)

(-> test-incremental-replay () t)
(defun test-incremental-replay ()
  "Check incremental evictions across chunk boundaries and limit changes."
  (let ((relay (relay-create)))
    (loop for (limit text expected) in '((6 "abcdef" "abcdef") (6 "g" "bcdefg")
                                         (6 "h" "cdefgh") (8 "i" "cdefghi")
                                         (5 "j" "fghij") (5 "kl" "hijkl")
                                         (0 "m" "") (3 "nopq" "opq"))
          for position = (length text) then (+ position (length text))
          do (let ((*relay-history-character-limit* limit)
                   (observer (make-instance 'detaching-observer :relay relay)))
               (transport-write relay text)
               (check (string= (relay-history-text relay) expected) "exact replay suffix")
               (relay-attach relay observer)
               (let* ((frame (structlisp:deque-pop-front (attachment-queue observer)))
                      (data  (rest (daemon-read-packet (make-string-input-stream frame)))))
                 (check (and (string= (getf data :history) expected)
                             (= (getf data :history-position) position)
                             (= (getf data :history-start) (- position (length expected))))
                        "a reconnect receives the visible history and absolute positions"))
               (relay-detach relay observer))))
  t)

(-> test-controller-geometry () t)
(defun test-controller-geometry ()
  "Verify independent defaults in both the handshake and the live relay."
  (dolist (mode '(:control :take-over))
    (loop for (options rows columns) in '((nil 30 90) ((:rows 40) 40 90)
                                          ((:columns 120) 30 120) ((:rows nil :columns nil) 30 90))
          do (let ((relay      (relay-create :rows 30 :columns 90))
                   (controller (make-instance 'attachment :mode mode)))
               (check (apply #'relay-attach relay controller options) "controller admitted")
               (let* ((frame (structlisp:deque-pop-front (attachment-queue controller)))
                      (data  (rest (daemon-read-packet (make-string-input-stream frame)))))
                 (check (and (= rows (getf data :rows) (transport-rows relay))
                             (= columns (getf data :columns) (transport-columns relay)))
                        "missing dimensions inherit the current terminal size"))
               (relay-detach relay controller))))
  t)

(-> test-replay () t)
(defun test-replay ()
  "Exercise handshake order, bounded replay and queue overflow."
  (let* ((transport (relay-create))
         (socket
          (make-instance 'sb-bsd-sockets:inet-socket :type ':stream :protocol ':tcp))
         (stream    (make-string-output-stream))
         (attachment
          (make-instance 'attachment :socket socket :stream stream :mode ':read-only)))
    (unwind-protect
        (let ((*relay-output-chunk-character-limit* 4)
              (*relay-history-character-limit*      5)
              (text                                 (format nil "abcdefghij~%")))
          (check
           (relay-attach transport attachment :rows 24 :columns 80 :styled-p nil
            :session-id "ORDER")
           "localgroup terminal accepts a read-only attachment")
          (transport-write transport text)
          (check (= (relay-history-position transport) (length text))
                 "the replay position includes characters evicted from bounded history")
          (let* ((frames
                  (bordeaux-threads:with-lock-held ((attachment-lock attachment))
                    (coerce (structlisp:deque->vector (attachment-queue attachment))
                            'list)))
                 (packets
                  (mapcar
                   (lambda (frame) (daemon-read-packet (make-string-input-stream frame)))
                   frames))
                 (handshake (first packets))
                 (output    (apply #'concatenate 'string (mapcar #'second (rest packets)))))
            (check
             (and (= (length frames) 4) (eq (first handshake) ':attached)
                  (string= (getf (rest handshake) :session-id) "ORDER")
                  (zerop (getf (rest handshake) :history-start))
                  (zerop (getf (rest handshake) :history-position))
                  (every (lambda (packet) (eq (first packet) ':output)) (rest packets))
                  (string= output text)
                  (string= (relay-history-text transport)
                           (subseq text (- (length text) 5))))
             "the handshake precedes bounded lossless output and exact replay"))
          (bordeaux-threads:with-lock-held ((attachment-lock attachment))
            (structlisp:deque-clear (attachment-queue attachment)))
          (relay-detach transport attachment)
          (relay-attach transport attachment :rows 24 :columns 80 :styled-p nil
                        :session-id "ORDER")
          (let* ((frame  (bordeaux-threads:with-lock-held ((attachment-lock attachment))
                           (structlisp:deque-pop-front (attachment-queue attachment))))
                 (packet (daemon-read-packet (make-string-input-stream frame))))
            (check (and (= (getf (rest packet) :history-start) (- (length text) 5))
                        (= (getf (rest packet) :history-position) (length text))
                        (string= (getf (rest packet) :history)
                                 (subseq text (- (length text) 5))))
                   "a new attachment receives absolute cursors after history eviction"))
          (let ((*attachment-queue-character-limit* 1))
            (check
             (and (not (attachment-send attachment '(:oversized)))
                  (attachment-closed-p attachment)
                  (structlisp:deque-empty-p (attachment-queue attachment))
                  (zerop (structlisp:deque-total-weight (attachment-queue attachment))))
             "attachment overflow closes the client and releases its queue")))
      (relay-detach transport attachment)
      (attachment-close attachment)
      (ignore-errors (sb-bsd-sockets:socket-close socket)))))

(defclass test-localgroup-close-stream (sb-gray:fundamental-character-output-stream)
          ((lock :initform (bordeaux-threads:make-lock "Image daemonp close stream")
            :reader test-localgroup-close-stream-lock :documentation
            "The lock protecting recorded transport operations.")
           (operations :initform nil :accessor test-localgroup-close-stream-operations
            :type list :documentation
            "The shutdown and close operations observed in call order.")
           (stall-writes-p :initarg :stall-writes-p :initform nil :reader
            test-localgroup-close-stream-stall-writes-p :type boolean :documentation
            "Whether writes wait for socket shutdown before returning.")
           (write-started-p :initform nil :accessor
            test-localgroup-close-stream-write-started-p :type boolean :documentation
            "Whether a stalled write has begun."))
          (:documentation
           "A stream double whose ordinary close and selected writes block."))

(defclass test-localgroup-socket nil
          ((stream :initarg :stream :reader test-localgroup-socket-stream :type
            test-localgroup-close-stream :documentation
            "The close stream sharing this socket double's operation log."))
          (:documentation
           "A socket double recording shutdown against its paired stream."))

(-> test-localgroup-close-stream--record (test-localgroup-close-stream t) null)
(defun test-localgroup-close-stream--record (stream operation)
  "Append OPERATION to STREAM's synchronized transport log."
  (bordeaux-threads:with-lock-held ((test-localgroup-close-stream-lock stream))
    (setf (test-localgroup-close-stream-operations stream)
          (append (test-localgroup-close-stream-operations stream) (list operation))))
  nil)

(-> test-localgroup-close-stream-operation-snapshot (test-localgroup-close-stream) list)
(defun test-localgroup-close-stream-operation-snapshot (stream)
  "Return a synchronized copy of STREAM's transport operations."
  (bordeaux-threads:with-lock-held ((test-localgroup-close-stream-lock stream))
    (copy-tree (test-localgroup-close-stream-operations stream))))

(defmethod sb-gray:stream-write-char ((stream test-localgroup-close-stream) character)
  "Accept CHARACTER without retaining output."
  (declare (ignore stream))
  character)

(defmethod sb-gray:stream-write-string
           ((stream test-localgroup-close-stream) string &optional (start 0) end)
  "Accept STRING's selected range, optionally waiting for socket shutdown."
  (declare (ignore start end))
  (when (test-localgroup-close-stream-stall-writes-p stream)
    (bordeaux-threads:with-lock-held ((test-localgroup-close-stream-lock stream))
      (setf (test-localgroup-close-stream-write-started-p stream) t))
    (loop until (find ':shutdown (test-localgroup-close-stream-operation-snapshot stream)
                      :key #'first)
          do (sleep 0.001)))
  string)

(defmethod sb-gray:stream-finish-output ((stream test-localgroup-close-stream))
  "Accept a finish request without blocking."
  (declare (ignore stream))
  nil)

(defmethod close ((stream test-localgroup-close-stream) &key abort)
  "Record closure and block forever when it is flushing rather than abortive."
  (test-localgroup-close-stream--record stream (list :close (not (null abort))))
  (unless abort (loop (sleep 60)))
  t)

(-> test-localgroup--bounded-call (function) (values boolean t))
(defun test-localgroup--bounded-call (function)
  "Call FUNCTION in a thread and report prompt return plus any failure."
  (let ((completed-p nil) (failure nil) (thread nil))
    (unwind-protect
        (progn
         (setf thread
                 (bordeaux-threads:make-thread
                  (lambda ()
                    (handler-case (funcall function)
                                  (error (condition) (setf failure condition)))
                    (setf completed-p t))
                  :name "Image daemonp bounded close test"))
         (let ((returned-p (wait-until (lambda () completed-p) 2)))
           (values returned-p failure)))
      (daemon-stop-thread thread))))

(-> test-localgroup-attachment-close-safety () t)
(defun test-localgroup-attachment-close-safety ()
  "Test overflow and explicit close use shutdown followed by abortive stream close."
  (flet ((shutdown-socket (socket &key direction)
           "Record DIRECTION against SOCKET without performing system I/O."
           (test-localgroup-close-stream--record (test-localgroup-socket-stream socket)
            (list :shutdown direction))
           nil))
    (let* ((stream (make-instance 'test-localgroup-close-stream))
           (socket (make-instance 'test-localgroup-socket :stream stream))
           (attachment
            (make-instance 'attachment :socket socket :stream stream :mode ':read-only)))
      (call-with-replacements
       (list (list 'sb-bsd-sockets:socket-shutdown #'shutdown-socket))
       (lambda ()
         (multiple-value-bind (returned-p failure)
             (test-localgroup--bounded-call (lambda () (attachment-close attachment)))
           (check (and returned-p (null failure))
            "explicit attachment close returns despite a flushing-close trap"))
         (check
          (equal (test-localgroup-close-stream-operation-snapshot stream)
                 '((:shutdown :io) (:close t)))
          "explicit attachment close shuts down socket I/O before abortive close"))))
    (let* ((stream    (make-instance 'test-localgroup-close-stream :stall-writes-p t))
           (socket    (make-instance 'test-localgroup-socket :stream stream))
           (attachment
            (make-instance 'attachment :socket socket :stream stream :mode ':read-only))
           (transport (relay-create))
           (writer    nil))
      (setf (relay-observers transport) (list attachment))
      (unwind-protect
          (call-with-replacements
           (list (list 'sb-bsd-sockets:socket-shutdown #'shutdown-socket))
           (lambda ()
             (setf writer
                     (bordeaux-threads:make-thread
                      (lambda () (image-daemon::attachment--writer-loop attachment))
                      :name "Image daemonp overflow close test")
                   (attachment-writer-thread attachment) writer)
             (check (attachment-send attachment '(:queued))
              "the attachment writer accepts output before it stalls")
             (check
              (wait-until
               (lambda ()
                 (bordeaux-threads:with-lock-held ((test-localgroup-close-stream-lock
                                                    stream))
                   (test-localgroup-close-stream-write-started-p stream)))
               2)
              "the attachment writer stalls inside transport output")
             (multiple-value-bind (returned-p failure)
                 (test-localgroup--bounded-call
                  (lambda ()
                    (let ((*attachment-queue-character-limit* 1))
                      (transport-write transport "overflow"))))
               (check (and returned-p (null failure))
                "terminal output returns while a stalled attachment is disconnected"))
             (check
              (wait-until
               (lambda ()
                 (find ':close (test-localgroup-close-stream-operation-snapshot stream)
                       :key #'first))
               2)
              "the disconnected attachment writer closes its stream promptly")
             (daemon-stop-thread writer)
             (let* ((operations     (test-localgroup-close-stream-operation-snapshot stream))
                    (close-position (position ':close operations :key #'first)))
               (check
                (and (= 1 (count ':shutdown operations :key #'first))
                     (= 1 (count ':close operations :key #'first))
                     close-position (plusp close-position)
                     (every
                      (lambda (operation)
                        (or (not (eq (first operation) ':close))
                            (eq (second operation) t)))
                      operations)
                     (eq (first (first operations)) ':shutdown)
                     (eq (second (first operations)) ':io)
                     (attachment-closed-p attachment)
                     (structlisp:deque-empty-p (attachment-queue attachment))
                     (not (bordeaux-threads:thread-alive-p writer)))
                "terminal overflow performs one synchronized shutdown and abortive writer close"))))
        (setf (relay-observers transport) nil)
        (daemon-stop-thread writer)))
    nil))

(defclass test-attachment-duplex-stream
    (test-localgroup-close-stream sb-gray:fundamental-character-input-stream)
  ((read-started :initform      (sb-thread:make-semaphore :count 0)
                 :reader        test-attachment-duplex-read-started
                 :documentation "Signals entry into the receiver's blocking read.")
   (reader-thread :initform nil :accessor test-attachment-duplex-reader-thread
                  :documentation "The receiver retained for fixture cleanup."))
  (:documentation "A duplex stream whose reads and writes require transport shutdown."))

(defmethod sb-gray:stream-read-char ((stream test-attachment-duplex-stream))
  "Block until the transport close callback supplies end of input."
  (setf (test-attachment-duplex-reader-thread stream) (bordeaux-threads:current-thread))
  (sb-thread:signal-semaphore (test-attachment-duplex-read-started stream))
  (loop until (find ':shutdown (test-localgroup-close-stream-operation-snapshot stream)
                    :key #'first)
        do (sleep 0.001))
  :eof)

(-> test-attachment-client-blocked-detach () t)
(defun test-attachment-client-blocked-detach ()
  "Require local exit to close a transport even when a detach write would block."
  (let* ((stream            (make-instance 'test-attachment-duplex-stream :stall-writes-p t))
         (completed         (sb-thread:make-semaphore :count 0))
         (client            nil)
         (failure           nil)
         (returned-p        nil)
         (receiver-reaped-p nil))
    (flet ((shutdown ()
             (test-localgroup-close-stream--record stream '(:shutdown :io))
             (close stream :abort t)))
      (unwind-protect
           (progn
             (setf client
                   (sb-thread:make-thread
                    (lambda ()
                      (handler-case
                          (daemon-attach-client-run
                           stream :mode         ':control
                           :input-ready-function
                           (lambda ()
                             (unless (sb-thread:wait-on-semaphore
                                      (test-attachment-duplex-read-started stream) :timeout 2)
                               (error "Attachment receiver did not start."))
                             t)
                           :read-event-function (lambda () :stream-end)
                           :close-function      #'shutdown)
                        (error (condition) (setf failure condition)))
                      (sb-thread:signal-semaphore completed))
                    :name "Blocked attachment detach test"))
             (setf returned-p (sb-thread:wait-on-semaphore completed :timeout 2)
                   receiver-reaped-p
                   (and returned-p
                        (not (sb-thread:thread-alive-p
                              (test-attachment-duplex-reader-thread stream))))))
        (shutdown)
        (when client (sb-thread:join-thread client :timeout 2))
        (when (test-attachment-duplex-reader-thread stream)
          (sb-thread:join-thread (test-attachment-duplex-reader-thread stream) :timeout 2)))
      (check (and returned-p (null failure))
             "local stream end closes the attachment without a blocking detach write")
      (check receiver-reaped-p "attachment exit reaps the receiver before returning"))))

(-> test-localgroup-blocking-read-lifecycle () t)
(defun test-localgroup-blocking-read-lifecycle ()
  "Test relay ownership transitions wake or preserve a blocking semantic read."
  (labels ((attachment (mode)
             (make-instance 'attachment :socket nil :stream (make-broadcast-stream) :mode
                            mode))

           (attach (transport client)
             (multiple-value-bind (attached-p released-p)
                 (relay-attach transport client :rows 24 :columns 80 :styled-p nil
                  :session-id "read-test")
               (declare (ignore released-p))
               (check attached-p "the relay accepts its test controller")))

           (run-ending-transition (transition)
             (let* ((transport (relay-create))
                    (client    (attachment ':control))
                    (result    ':pending)
                    (reader    nil))
               (transport-start transport)
               (attach transport client)
               (unwind-protect
                   (progn
                    (setf reader
                            (bordeaux-threads:make-thread
                             (lambda () (setf result (transport-read-event transport)))
                             :name "Autolith relay lifecycle read test"))
                    (sleep 0.05)
                    (check
                     (and (eq result ':pending) (bordeaux-threads:thread-alive-p reader))
                     "the relay read blocks before ownership changes")
                    (ecase transition
                      (:stop
                       (transport-stop transport))
                      (:detach
                       (check (relay-detach transport client)
                        "detaching reports released control"))
                      (:release
                       (relay-release-control transport)))
                    (check (wait-until (lambda () (not (eq result ':pending))) 2)
                     "an ending ownership transition wakes the relay read")
                    (check (eq result ':stream-end)
                     "an ownership transition without a controller ends input"))
                 (transport-stop transport)
                 (attachment-close client)
                 (when reader (bordeaux-threads:join-thread reader))))))
    (dolist (transition '(:stop :detach :release)) (run-ending-transition transition))
    (let* ((transport    (relay-create))
           (first-client (attachment ':control))
           (next-client  (attachment ':take-over))
           (result       ':pending)
           (reader       nil))
      (transport-start transport)
      (attach transport first-client)
      (unwind-protect
          (progn
           (setf reader
                   (bordeaux-threads:make-thread
                    (lambda () (setf result (transport-read-event transport))) :name
                    "Autolith relay takeover read test"))
           (sleep 0.05)
           (attach transport next-client)
           (sleep 0.05)
           (check (and (eq result ':pending) (bordeaux-threads:thread-alive-p reader))
            "controller takeover keeps the empty relay read blocked")
           (check (relay-enqueue-event transport next-client ':replacement-event)
            "the replacement controller can queue input")
           (check (wait-until (lambda () (not (eq result ':pending))) 2)
            "replacement controller input wakes the relay read")
           (check (eq result ':replacement-event)
            "the relay read returns replacement controller input"))
        (transport-stop transport)
        (attachment-close first-client)
        (attachment-close next-client)
        (when reader (bordeaux-threads:join-thread reader)))))
  nil)

(-> test-relay-finish-exit () t)
(defun test-relay-finish-exit ()
  "Require RELAY-FINISH to deliver queued output and then the exit to a real client."
  (let ((listener      (make-instance 'sb-bsd-sockets:inet-socket :type ':stream :protocol ':tcp))
        (transport     (relay-create))
        (output        (make-string-output-stream))
        (client-socket nil)
        (client-stream nil)
        (server-socket nil)
        (attachment    nil)
        (client        nil)
        (result        nil))
    (unwind-protect
         (progn
           (setf (sb-bsd-sockets:sockopt-reuse-address listener) t)
           (sb-bsd-sockets:socket-bind listener (sb-bsd-sockets:make-inet-address "127.0.0.1") 0)
           (sb-bsd-sockets:socket-listen listener 1)
           (multiple-value-setq (client-socket client-stream)
             (daemon-connect (nth-value 1 (sb-bsd-sockets:socket-name listener))))
           (setf server-socket (sb-bsd-sockets:socket-accept listener)
                 attachment (attachment-create server-socket
                                               (daemon-socket-stream server-socket)
                                               ':control))
           (check (relay-attach transport attachment :rows 24 :columns 80 :styled-p nil
                                                     :session-id "EXIT")
                  "the relay accepts a controlling client")
           (setf client
                 (sb-thread:make-thread
                  (lambda ()
                    (setf result
                          (daemon-attach-client-run client-stream
                                                    :socket               client-socket
                                                    :mode                 ':control
                                                    :input-ready-function (lambda () nil)
                                                    :read-event-function  (lambda () nil)
                                                    :output-stream        output)))
                  :name "Relay finish client"))
           (transport-write transport "goodbye")
           (check (handler-case
                      (progn (relay-finish transport :status 70 :details '(:capsule :absent))
                             nil)
                    (error () t))
                  "details are limited to keywords naming strings or integers")
           (relay-finish transport :status 70 :message "Recovering."
                                   :details '(:capsule "/state/crashes/1.sexp"))
           (check (wait-until (lambda () (not (sb-thread:thread-alive-p client))) 5)
                  "the client returns once the application exit arrives")
           (check (equal result '(:status 70 :message "Recovering."
                                  :details (:capsule "/state/crashes/1.sexp")))
                  "the client returns the application's exit status, message, and details")
           (check (search "goodbye" (get-output-stream-string output))
                  "output queued before the exit is delivered first")
           (check (not (relay-attached-p transport))
                  "finishing releases the controlling attachment"))
      (when (and client (sb-thread:thread-alive-p client))
        (sb-thread:terminate-thread client))
      (when attachment (ignore-errors (attachment-close attachment)))
      (when client-socket (ignore-errors (sb-bsd-sockets:socket-close client-socket)))
      (ignore-errors (sb-bsd-sockets:socket-close listener)))))

(-> test-attachment-host-packets () t)
(defun test-attachment-host-packets ()
  "Test host packet delivery and receiver-driven attachment termination."
  (dolist (stop-p '(nil t))
    (let* ((wire     (with-output-to-string (stream)
                       (daemon-write-packet stream '(:output "before"))
                       (daemon-write-packet stream '(:host-end :id "G1"))
                       (daemon-write-packet stream '(:output "after"))))
           (stream   (make-string-input-stream wire))
           (output   (make-string-output-stream))
           (received nil))
      (check
       (null (daemon-attach-client-run
              stream :mode          ':control
              :input-ready-function (lambda () nil)
              :read-event-function  (lambda () nil)
              :close-function       (lambda () (close stream))
              :output-stream        output
              :packet-function      (lambda (packet) (setf received packet) stop-p)))
       "a host control packet does not invent an application exit")
      (check (equal received '(:host-end :id "G1")) "the host receives the complete packet")
      (check (string= (get-output-stream-string output)
                      (if stop-p "before" "beforeafter"))
             "the host decides whether reception continues"))))

(-> test-attachment-host-replies () t)
(defun test-attachment-host-replies ()
  "Require a client's own packets to reach the host's packet function on the relay side."
  (let ((listener      (make-instance 'sb-bsd-sockets:inet-socket :type ':stream :protocol ':tcp))
        (transport     (relay-create))
        (pending       (list '(:host-note :id "N1") '(:host-note :id "N2")))
        (received      nil)
        (client-socket nil)
        (client-stream nil)
        (attachment    nil)
        (reader        nil)
        (client        nil))
    (unwind-protect
         (progn
           (setf (sb-bsd-sockets:sockopt-reuse-address listener) t)
           (sb-bsd-sockets:socket-bind listener (sb-bsd-sockets:make-inet-address "127.0.0.1") 0)
           (sb-bsd-sockets:socket-listen listener 1)
           (multiple-value-setq (client-socket client-stream)
             (daemon-connect (nth-value 1 (sb-bsd-sockets:socket-name listener))))
           (let ((server-socket (sb-bsd-sockets:socket-accept listener)))
             (setf attachment (attachment-create server-socket
                                                 (daemon-socket-stream server-socket)
                                                 ':control)))
           (relay-attach transport attachment :rows 24 :columns 80 :styled-p nil
                                              :session-id "HOST")
           (setf reader
                 (sb-thread:make-thread
                  (lambda ()
                    (image-daemon:relay-read-attachment
                     transport attachment
                     :packet-function (lambda (packet) (push packet received))))
                  :name "Host packet reader")
                 client
                 (sb-thread:make-thread
                  (lambda ()
                    (daemon-attach-client-run client-stream
                                              :socket               client-socket
                                              :mode                 ':control
                                              :input-ready-function (lambda () nil)
                                              :read-event-function  (lambda () nil)
                                              :outgoing-function    (lambda () (shiftf pending nil))
                                              :output-stream        (make-broadcast-stream)))
                  :name "Host packet client"))
           (check (wait-until (lambda () (= (length received) 2)) 5)
                  "the host's packet function receives the client's packets")
           (check (equal (reverse received) '((:host-note :id "N1") (:host-note :id "N2")))
                  "the packets arrive whole and in order")
           (relay-finish transport :status 0)
           (check (wait-until (lambda () (not (sb-thread:thread-alive-p client))) 5)
                  "the client still ends on the application's exit"))
      (when (and client (sb-thread:thread-alive-p client))
        (sb-thread:terminate-thread client))
      (when attachment (ignore-errors (attachment-close attachment)))
      (when client-socket (ignore-errors (sb-bsd-sockets:socket-close client-socket)))
      (when (and reader (sb-thread:thread-alive-p reader))
        (sb-thread:terminate-thread reader))
      (ignore-errors (sb-bsd-sockets:socket-close listener)))))

(defclass borrowed-attachment (attachment)
  ((released-p :initform nil :accessor borrowed-attachment-released-p
               :documentation "Whether cleanup acquired the queue lock successfully."))
  (:documentation "A formatted attachment whose stream belongs to another owner."))

(defmethod image-daemon:attachment-packet-string ((attachment borrowed-attachment) packet)
  "Add an application-specific terminator without ordinary daemon framing."
  (declare (ignore attachment))
  (concatenate 'string packet "!"))

(defmethod image-daemon:attachment-release-transport ((attachment borrowed-attachment))
  "Release socket I/O and membership without closing the owner's stream."
  (image-daemon:attachment-shutdown attachment)
  (bordeaux-threads:with-lock-held ((attachment-lock attachment))
    (setf (borrowed-attachment-released-p attachment) t))
  nil)

(-> test-attachment-composition () t)
(defun test-attachment-composition ()
  "Exercise deferred FIFO drain, bounded admission and borrowed transport ownership."
  (let* ((socket     (make-instance 'sb-bsd-sockets:inet-socket :type ':stream :protocol ':tcp))
         (stream     (make-string-output-stream))
         (lock       (bordeaux-threads:make-lock "Borrowed transport"))
         (attachment (make-instance 'borrowed-attachment :socket socket :stream stream
                                    :mode ':read-only :transport-lock lock)))
    (unwind-protect
         (progn
           (check (eq lock (image-daemon::attachment-transport-lock attachment))
                  "the owner supplies its shared transport lock")
           (check (eq ':accepted (image-daemon:attachment-try-send attachment "first"))
                  "custom formatting admits a deferred packet")
           (check (null (attachment-writer-thread attachment))
                  "construction and queueing do not start a writer")
           (let ((*attachment-queue-character-limit* 0))
             (image-daemon:attachment-seal attachment "last"))
           (check (and (null (borrowed-attachment-released-p attachment))
                       (eq ':closed (image-daemon:attachment-try-send attachment "late")))
                  "seal bypasses capacity and closes admission without cleanup")
           (attachment-finish attachment "duplicate")
           (check (string= "first!last!" (get-output-stream-string stream))
                  "finish starts the sealed queue and drains it in FIFO order exactly once")
           (check (and (borrowed-attachment-released-p attachment)
                       (open-stream-p stream)
                       (not (sb-thread:thread-alive-p (attachment-writer-thread attachment))))
                  "writer exit releases borrowed ownership without closing its stream")
           (attachment-close attachment)
           (check (open-stream-p stream) "repeated lifecycle cleanup respects borrowed ownership"))
      (attachment-close attachment)
      (close stream)
      (sb-bsd-sockets:socket-close socket)))
  (dolist (send-function (list #'image-daemon:attachment-try-send #'attachment-send))
    (let* ((socket     (make-instance 'sb-bsd-sockets:inet-socket :type ':stream :protocol ':tcp))
           (stream     (make-string-output-stream))
           (attachment (make-instance 'borrowed-attachment :socket socket :stream stream
                                      :mode ':read-only)))
      (unwind-protect
           (progn
             (image-daemon:attachment-try-send attachment "old")
             (let ((*attachment-queue-character-limit* 1))
               (check (eq (if (eq send-function #'attachment-send) nil ':overflow)
                          (funcall send-function attachment "large"))
                      "overflow reports the appropriate status"))
             (check (and (attachment-closed-p attachment)
                         (structlisp:deque-empty-p (attachment-queue attachment))
                         (eq (not (null (borrowed-attachment-released-p attachment)))
                             (eq send-function #'attachment-send)))
                    "only Boolean send releases transport synchronously, outside the queue lock")
             (check (eq ':closed (image-daemon:attachment-try-send attachment "late"))
                    "admission after overflow reports closed")
             (image-daemon:attachment-start attachment)
             (check (null (attachment-writer-thread attachment))
                    "overflow prevents deferred writer launch"))
        (attachment-close attachment)
        (close stream)
        (sb-bsd-sockets:socket-close socket)))))

(-> test-attachment-deferred-lifecycle () t)
(defun test-attachment-deferred-lifecycle ()
  "Race start with abortive close and finish, and exercise writer unwind cleanup."
  (dolist (operation (list #'attachment-close
                          (lambda (attachment) (attachment-finish attachment "final"))))
    (dotimes (iteration 20)
      (declare (ignorable iteration))
      (let* ((socket     (make-instance 'sb-bsd-sockets:inet-socket :type ':stream :protocol ':tcp))
             (stream     (make-string-output-stream))
             (attachment (make-instance 'borrowed-attachment :socket socket :stream stream
                                        :mode ':read-only))
             (gate       (sb-thread:make-semaphore))
             (starter    (sb-thread:make-thread
                          (lambda ()
                            (sb-thread:wait-on-semaphore gate)
                            (image-daemon:attachment-start attachment)))))
        (unwind-protect
             (progn
               (sb-thread:signal-semaphore gate)
               (funcall operation attachment)
               (daemon-stop-thread starter)
               (image-daemon:attachment-start attachment)
               (check (and (attachment-closed-p attachment)
                           (borrowed-attachment-released-p attachment)
                           (or (null (attachment-writer-thread attachment))
                               (not (sb-thread:thread-alive-p
                                     (attachment-writer-thread attachment)))))
                      "concurrent start and lifecycle cleanup leave no live writer"))
          (attachment-close attachment)
          (close stream)
          (sb-bsd-sockets:socket-close socket)))))
  (dolist (failure-p '(nil t))
    (let* ((socket     (make-instance 'sb-bsd-sockets:inet-socket :type ':stream :protocol ':tcp))
           (stream     (make-string-output-stream))
           (attachment (make-instance 'borrowed-attachment :socket socket :stream stream
                                      :mode ':read-only)))
      (unwind-protect
           (progn
             (when failure-p
               (close stream)
               (image-daemon:attachment-try-send attachment "broken"))
             (image-daemon:attachment-start attachment)
             (daemon-stop-thread (attachment-writer-thread attachment))
             (check (and (borrowed-attachment-released-p attachment)
                         (attachment-closed-p attachment))
                    "both forced termination and write failure run writer cleanup"))
        (attachment-close attachment)
        (close stream)
        (sb-bsd-sockets:socket-close socket)))))

(-> test-attachment-start-failure () t)
(defun test-attachment-start-failure ()
  "Require failed thread creation to propagate after releasing transport ownership."
  (dolist (operation '(:start :finish :create))
    (let* ((socket     (make-instance 'sb-bsd-sockets:inet-socket :type ':stream :protocol ':tcp))
           (stream     (make-string-output-stream))
           (attachment (make-instance 'borrowed-attachment :socket socket :stream stream
                                      :mode ':read-only))
           (failure    (make-condition 'simple-error :format-control "Injected startup failure")))
      (unwind-protect
           (progn
             (image-daemon:attachment-try-send attachment "queued")
             (call-with-replacements
              (list (list 'bordeaux-threads:make-thread
                          (lambda (&rest arguments)
                            (declare (ignore arguments))
                            (error failure))))
              (lambda ()
                (check (eq failure
                           (handler-case
                               (ecase operation
                                 (:start
                                  (image-daemon:attachment-start attachment))
                                 (:finish
                                  (attachment-finish attachment "last"))
                                 (:create
                                  (attachment-create socket stream ':read-only)))
                             (error (condition) condition)))
                       "startup propagates the identical thread creation condition")))
             (if (eq operation ':create)
                 (check (not (open-stream-p stream))
                        "construct-and-start releases its default owned transport on failure")
                 (check (and (attachment-closed-p attachment)
                             (borrowed-attachment-released-p attachment)
                             (structlisp:deque-empty-p (attachment-queue attachment))
                             (null (attachment-writer-thread attachment))
                             (open-stream-p stream))
                        "failed startup closes admission and releases borrowed ownership outside locks")))
        (attachment-close attachment)
        (close stream)
        (sb-bsd-sockets:socket-close socket)))))
