// Historical loose-tree callers cannot establish a live installation owner or
// authenticate the policy for the target generation. The managed maintenance
// gate validates the module and Primary under that ownership.
process.stderr.write('Node validation requires authenticated managed activation. Prepare the edition with the component manager, then review activation.\n')
process.exitCode = 1
