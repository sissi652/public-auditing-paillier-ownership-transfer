```
# A Public Auditing Scheme with t n Threshold and Paillier Based Ownership Transfer without Full User Participation
Source code for manuscript submitted to PeerJ Computer Science.

This repository contains Java implementations for the n‑threshold public auditing and Paillier‑based ownership transfer scheme proposed in this paper.
It also includes reproduction code of two benchmark schemes (Reference 25 and Reference 28) for experimental comparison.

## Project Structure
```

demo-transfer-forsecond/
├── src/com/demo/
│   ├── AuditExperiment.java   # Reproduction code of Reference 25
│   ├── scheme28qunzu.java     # Reproduction code of Reference 28
│   ├── SchemeDemo.java         # The proposed scheme (this paper's work)
├── lib/                        # External pairing cryptography dependency libraries
├── results/                    # Save output experimental results
└── demo.iml                    # IntelliJ IDEA project configuration file

```

## Environment
- Programming Language: Java
- IDE: IntelliJ IDEA
- Dependencies: Pairing cryptography library, stored inside folder `lib/`
> This is a Java project, no pip / Python dependencies.

## How to run
1. Download the whole repository source code. Open folder `demo-transfer-forsecond` as project inside IntelliJ IDEA.
2. Ensure the libraries inside `lib` folder are added as project library within IDEA.
3. Choose one main class to execute:
   - `SchemeDemo.java`: Run our proposed scheme
   - `AuditExperiment.java`: Run benchmark scheme from Reference 25
   - `scheme28qunzu.java`: Run benchmark scheme from Reference 28
4. Directly run selected class inside IDEA.

## Dataset
This paper adopts simulated test data for simulation experiments. Test sample data is included within repository. No large external dataset required.

## Citation
```bibtex
@article{submitted2027auditing,
  title={A Public Auditing Scheme with t n Threshold and Paillier Based Ownership Transfer without Full User Participation},
  author={Xi Zeng, Yilin Yuan, Jianfang Lu, Bo Gao1,Zichen Li},
  journal={PeerJ Computer Science},
  year={Submitted}
}
```

## License

MIT License
