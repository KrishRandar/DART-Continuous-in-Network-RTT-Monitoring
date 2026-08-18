# DART in Software (BMv2)

This repository is a BMv2 + Mininet replication of the paper [DART: Continuous In-Network Round-Trip Time Monitoring](https://dl.acm.org/doi/10.1145/3544216.3544222) (SIGCOMM '22) by Satadal Sengupta, Hyojoon Kim, and Jennifer Rexford.

While the original paper artifacts target a Tofino switch, this project reproduces the workflow, tracking mechanisms, and analysis in a software switch environment (BMv2) using the Portable Switch Architecture (PSA).

This was developed as a course project presentation by Krish Randar (230101056) and Samar Warsi (230101064).

## Architecture and Implementation

The P4 implementation strictly follows the DART processing phases but adapts them for the BMv2 backend (`p4c-bm2-psa`):

*   **Ingress Pipeline**: Triage and timestamps -> Packet Identification -> Range Tracker Logic -> Routing and Forking.
*   **Egress Pipeline**: Replica Triage -> RTT Report Generation -> Core Egress Tracking Logic -> State Cleanup and Final Dispatch.
*   **Packet Headers**: The implementation defines and parses custom headers to support DART operations, including `ethernet_h`, `ipv4_h`, `tcp_h`, `bridged_md_h` (for metadata bridging), `p4rtt_recirc_h` (for recirculation state), and `rtt_report_h` (for generating telemetry).

### Overcoming BMv2 Limitations

Translating the Tofino implementation to BMv2 required addressing several architectural differences:

1.  **The Forking Mechanism (Multicast)**: BMv2's clone mechanism processes each cloned packet through the parser code again before going to egress. This was solved by using multicast, ensuring packets skip unnecessary parser stages.
2.  **Metadata Preservation via Recirculation Headers**: The PSA specification states that user-defined metadata should be preserved between ingress and egress. However, this implicit metadata passing failed to compile on the BMv2 PSA backend. This was resolved by carrying recirculation state explicitly inside the packet itself using custom headers (setting the Ethertype to a custom `PRTT` type) and routing the packet to a recirculation port.

## Experiments and Setup

The project validates the software implementation using a Mininet topology, replicating key evaluations from the paper.

### 1. Interception Attack Detection Setup

*   **Approach**: Full BGP interception simulation using a Mininet BGP hijacking demo.
*   **Problem**: Mininet virtual links do not add delay by default, making the hijack attack invisible to delay-based metrics.
*   **Solution**: Delay was injected using `tc netem` at `t=15s` to properly emulate the RTT spike that occurs during an actual interception.
*   **Detection**: DART accurately detects the attack using a sliding Min-Window Detection Algorithm. The algorithm tracks window minima, establishes a baseline, and flags windows that cross a threshold margin as suspected or confirmed attacks.

### 2. Validation under Heavy Load and Reordering

*   **Setup**: Senders transmitting data at 2Mbps. Reordering percentage varied using `tc netem` (0%, 2%, 5%, 8%).
*   **Goal**: Compare the number of valid RTT samples extracted by DART versus `tcptrace` as reordering increases.
*   **Observations**: 
    *   There is a non-zero count gap even at 0% reorder, indicating some retransmissions occurred due to heavy load.
    *   As the reordering percentage increases, the count gap between `tcptrace` and DART widens, highlighting that higher reordering results in a lower number of clean RTT samples captured by DART.

## Decomposition of RTT

The implementation successfully breaks down the end-to-end RTT into the **Internal Leg RTT** and **External Leg RTT**. Observations show that the internal leg RTT is minimal, correctly reflecting that the switch is situated closer to the internal hosts.

## Repository Structure

*   `src/p4/`: Contains the P4 PSA source code (`p4rtt_bmv2_psa.p4`) and related includes.
*   `src/mininet/`: Python scripts for Mininet topologies and running experiment phases.
*   `scripts/`: Bash scripts to execute specific validations and replay PCAP traces.
*   `results/`: Directory where the resulting graphs, PCAPs, and data are captured.
*   `config/`: Setup configuration files.

## Running the Experiments

To run the interception replay simulation:
```bash
./scripts/run_interception_replay.sh
```

To run the validation experiment evaluating sample counts:
```bash
./scripts/run_validation_experiment_a.sh
```

## References

1.  [DART SIGCOMM '22 Paper](https://dl.acm.org/doi/10.1145/3544216.3544222)
2.  [Original DART Artifacts (Tofino)](https://github.com/SatadalSengupta/sigcomm22-paper67-artifacts)
3.  [Mininet BGP Path Hijacking Demo](https://github.com/mininet/mininet/wiki/BGP-Path-Hijacking-Attack-Demo)
4.  [P4 Portable Switch Architecture (PSA) Specification](https://p4lang.github.io/p4-spec/docs/PSA.pdf)
