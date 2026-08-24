# Architecture

`Claim -> immutable evidence round -> independent validator reconstruction -> exact canonical report -> certificate`.

Each claim fixes its statement, domain, allowed evidence taxonomy, minimum independently derived authorities, and minimum evidence types. A certificate is issued only when every submitted source is available, hash-bound, semantically supportive, type-consistent, content-unique, and satisfies both diversity thresholds. Challenges create a fresh round rather than mutating prior evidence or certificates.
