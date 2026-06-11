### Oplogs


- Introduced **WithMacFn**, **WithVerifyFn** options to define the functions used to compute and verify the MAC per-operation. Also introduced **WithBackend** as alternative (set a crypto provider backedn for computations) --> Removed with the following rationale: the DB is created with a key and a crypto orchestrator. The DB layer knows the key and how to compute/verify MACs. 

