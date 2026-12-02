# Security reporting and offline admission

For private vulnerability reports, email parametricprojecthq@gmail.com. The project owner monitors this mailbox. Include the affected edition, receipt and a short redacted description. Obtain official software and signed security updates from [GitHub Releases](https://github.com/parametricproject/parametric/releases).

Establish that parametricprojecthq@gmail.com belongs to Parametric Project independently of GitHub and the downloaded files, for example through a previously verified contact. Write a new message to that verified address and request the official public-key fingerprint, release archive and inventory SHA-256 digests, and current authenticated admission revision and digest. Compare the reply with the files before installation or import. If you cannot establish the address independently or the values differ, stop.

A persistent admission has no scheduled renewal. A disconnected installation may continue to regard a previously admitted edition as eligible indefinitely if it never receives an authenticated withdrawal. Published information takes effect on that installation when the applicable signed snapshot is received and accepted. If you learn that an edition has been withdrawn, stop using it while arranging delivery. A finite exception ends at the exact signed deadline for that edition.

From a trusted connected device obtain the status file and detached signature. Confirm the bound public root, expected revision and exact status digest through the independent authentication route identified in the release instructions. Transfer both files to the offline installation. With the Engine stopped, use `c refresh`, supply the files and the verified digest, and check the acknowledged head and affected edition with `c security`. On an indeterminate result, inspect the current head and use supported recovery before proceeding. Keep evidence of committed or uncertain operations and avoid retrying them.

Admission reflects the last authenticated disposition received for a specific edition. It gives no continuous vulnerability clearance. Area B decides each governed operation independently, with the existing Ask/Block and independent approval requirements. Security maintenance is best effort. Consumer registration, subscriptions and mandatory online verification are unnecessary for offline operation.

FreeCAD dev.6 is supplied separately for local development. Consult its receipt-specific security notice. Locally trusted executable code runs with the operator account privileges.
