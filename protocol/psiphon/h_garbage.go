package psiphon

// The tunnel core is written as if the process were its own: while it connects it collects all
// garbage again and again, and it sets the runtime's GC percent to 5, for good. That is for the whole
// core: with a Psiphon outbound in the profile, every protocol ran with a collection for each few
// hundred KB it allocated, hundreds a minute on an idle iPhone. buildConfig turns both off
// (DisableForcedGarbageCollection); the runtime's own limits and the OOM killer keep the memory low.
