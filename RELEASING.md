# SDK releases

The Go module follows independent semantic versioning. The release workflow
runs only when dispatched on an existing protected vX.Y.Z tag. It verifies
that the commit is in main and reruns the module checks before drafting a
GitHub release. The workflow never creates tags or publishes the draft.

1. Review the API diff and compatibility. Wait for the Go tests on main.
2. Protect version tags, restrict the sdk-release environment to approved
   tags and require a reviewer. Set the RELEASE_ENABLED repository variable
   to true only after these controls are in place.
3. After approval, create the reviewed tag on main. Dispatch the workflow
   at that tag. Verify the draft points to the reviewed SHA before publishing.
4. Verify the tagged module resolves through the public Go proxy before
   updating downstream consumers. Disable the gate to pause drafting.
