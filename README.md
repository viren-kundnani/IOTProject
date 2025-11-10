# RPL DIO Replay Attack & Mitigation Simulation in ns-3

This project presents a simulation of a **DIO (DODAG Information Object) replay attack** in RPL-based IoT networks using the **ns-3 simulator**. It implements and validates a lightweight, stateful mitigation mechanism designed to run on resource-constrained child nodes to detect and reject malicious DIO packets.

-----

## Problem: The DIO Replay Attack

The IPv6 Routing Protocol for Low-Power and Lossy Networks (RPL) is the standard for routing in IoT. It builds a network topology (a DODAG) using control messages, primarily the **DIO message**. Nodes broadcast DIOs to advertise their rank (distance from the root) and establish upward routes.

However, RPL is vulnerable to replay attacks. In a DIO replay attack, a malicious node on the network:

1.  **Captures** a legitimate DIO packet from a valid router.
2.  **Replays** this *exact packet* (with the same sequence number and rank) repeatedly, often in a high-frequency burst.

This attack can disrupt the network, force nodes to select stale or suboptimal parent nodes, create routing loops, or partition the network.

-----

## Proposed Solution: Stateful Sequence-Sender Validation

This simulation implements a lightweight, stateful defense mechanism directly on the child nodes (`DioChildReceiverApp`). This approach avoids costly cryptographic operations and relies on a simple state map.

The mitigation logic is as follows:

1.  Each child node maintains a map: `m_seqInfo` which tracks `sequence_number` -\> `(first_sender_address, first_seen_time)`.
2.  **When a DIO is received:**
      * **New Sequence:** If the sequence number is new, the node records the sender's IP and the arrival time. The packet is **`&#10003; ACCEPTED`**.
      * **Repeated Sequence:** If the sequence number is already in the map, the node checks the sender's IP.
      * **Replay Detection:** If the new sender's IP is **different** from the recorded sender's IP AND it arrives within a short time window (`m_replayThreshold`), the packet is classified as a malicious replay and **`&#10007; REJECTED`**.

This method effectively filters out packets from an attacker impersonating a legitimate router, as the attacker's transmission (same sequence, different source) will be flagged.

-----

## Simulation Architecture

The simulation is built in a single file (`dio-neighbor-attack.cc`) and consists of three main C++ application components.

### Topology

The network uses a **CSMA (Carrier-Sense Multiple Access)** channel to simulate a shared broadcast LAN. This is a critical design choice, as it allows all nodes (the legitimate router, the attacker, and all child nodes) to reside on the same link, enabling the attacker to both capture and replay packets effectively.

### Components

  * `DioRouterApp` (Legitimate Router)
      * Simulates a valid RPL parent node.
      * Periodically broadcasts legitimate DIO messages with a monotonically increasing sequence number.
  * `DioAttackerApp` (Malicious Attacker)
      * Listens on the same broadcast channel as the other nodes.
      * Captures the first legitimate DIO it hears.
      * After a short delay (`m_attackDelay`), it begins a "replay storm," sending the *identical* captured packet `m_replayCount` times at a rapid interval (`m_replayGap`).
  * `DioChildReceiverApp` (Child Node with Mitigation)
      * Represents the constrained IoT device.
      * Listens for all DIOs.
      * Runs the **Proposed Solution** logic on every packet it receives.
      * Logs every "ACCEPTED" and "REJECTED" decision to the console for analysis.

-----

## Simulation Flow

When the simulation runs, the following event sequence occurs:

1.  **Init:** The Router, Attacker, and Child nodes are created and connected to the CSMA LAN.
2.  **Broadcast (Legit):** At `T=1.0s`, the Router broadcasts its first DIO (e.g., `seq=1`).
3.  **Capture & Accept:**
      * The Attacker captures `seq=1` and schedules its attack.
      * The Child nodes receive `seq=1` from the *Router's IP*. Since it's a new sequence, they log it and **`&#10003; ACCEPT`** it.
4.  **Attack:** At `T=1.5s`, the Attacker begins replaying its captured `seq=1` packet.
5.  **Mitigation:**
      * The Child nodes receive `seq=1` again, but this time from the *Attacker's IP*.
      * The mitigation logic kicks in: `seq=1` is already known, the sender is different, and the arrival time is within the `m_replayThreshold` (0.5s).
      * The packet is identified as a replay and **`&#10007; REJECTED`**. This repeats for the entire attack storm.
6.  **Network Heals:** At `T=9.0s`, the Router broadcasts its next *new* DIO (`seq=2`).
7.  **Normal Operation:** The Child nodes receive `seq=2`. Since it's a new sequence, they log it and **`&#10003; ACCEPT`** it, proving the mitigation does not block legitimate network traffic.

-----

## 🚀 How to Run

1.  **Prerequisites:** You must have a working `ns-3` (e.g., `ns-3.45` or similar) environment installed.

2.  **Place Code:** Copy the `dio-neighbor-attack.cc` file into the `scratch/` directory of your `ns-3` installation.

3.  **Build & Run:** Navigate to your `ns-3` root directory and use `waf` (or `ns-3` for newer versions) to build and run the simulation:

    ```bash
    ./ns3 build
    ./ns3 run scratch/dio-neighbor-attack
    ```

-----

## 📊 Results & Analysis

The simulation's effectiveness is logged directly to the console. You can analyze the output to see the mitigation in action.

The console log will clearly show the child nodes processing packets:

```
[T=1.002s] Node 2 ✓ ACCEPTED DIO seq=1 rank=2 from 2001:db8::1
...
[T=1.504s] Attacker (Node 1) REPLAYED DIO: DIO seq=1 rank=2 ts=1.000 (remaining=0)
...
[T=1.506s] Node 2 ✗ REJECTED duplicate DIO seq=1 rank=2 from 2001:db8::2 
...
[T=9.002s] Node 2 ✓ ACCEPTED DIO seq=2 rank=2 from 2001:db8::1
```

In a typical test run, the mitigation mechanism demonstrates a high detection rate. For example, in a simulation with **32** total DIO packets received by a child (legitimate + replayed), **28** were correctly identified as malicious and rejected, achieving an **87.5% rejection rate** and successfully neutralizing the attack.
