StorageError defined in [@error.rs](file:///Users/alexrudy/Development/alexrudy/emporium/storage-driver/src/error.rs) is a bit too general - it doesn't expose anything about the cause of a given error. It has to contain something equivalent to `Box<dyn Error>` since it will be retuned by different storage backends, but right now, it only povides information about the name of the engine.

I'd like to propose a `StorageErrorKind` enum which can be used to describe the way an error came about, without depending directly on the underlying storage driver. For example, we should have a `NotFound` error kind for when a file is not found.

As well, I would like StorageError to have the ability to capture a backtrace and capture a spantrace, and provide the necessary metadata to introspect the error (like the name of the bucket, the filepath).

Finally, it would be good if the error provided information about what the caller can do - is the error something that might have a different return value if retried? Is the error indicative of a fault in the backing service, or the arguments provided to the call?

Before doing the work to use a new error type, read as much of the codebase as necessary, and propose a new error type and error kind type in [@error.rs](file:///Users/alexrudy/Development/alexrudy/emporium/storage-driver/src/error.rs) (you can make the changes there) and we can iterate from that point.
