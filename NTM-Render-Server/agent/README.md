# Agent

`ntm_agent.py` is the original heartbeat-only example and is kept for compatibility.
The full node runtime (mutual-TLS data plane, private DNS, signed dataset sync, tunnels, event storage) is now part of the library:

    ntm-mesh join --server https://CONTROLLER --token ntmenroll_XXXX --name my-node --advertise-host 10.0.0.12
    ntm-mesh run

It has no remote shell and no arbitrary command execution: the controller controls it only by publishing a signed dataset.
