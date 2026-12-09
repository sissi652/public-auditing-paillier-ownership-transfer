package com.demo;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;

import java.io.File;
import java.io.FileInputStream;
import java.security.MessageDigest;
import java.util.*;

/**
 * PAPER "Blockchain-Based Accountable Auditing With Multi-Ownership Transfer"
 * - Algorithm 1: KeyGen & KAgg
 * - Algorithm 2: TagGen
 * - Algorithm 3: AuditProof
 * - Algorithm 4: AuditVerify
 * - Algorithm 5: Transfer
 *
 * @author
 */
public class AuditExperiment {

    static Pairing pairing;
    static Element g;
    static Element u;

    /**
     * Owner class - corresponds to Client in the paper
     */
    static class Owner {
        int id;
        Element sk;  // Private Key sk_i ﹋ Zq
        Element pk;  // Public key pk_i = g^{sk_i} ﹋ G1

        Owner(int id) {
            this.id = id;
            this.sk = pairing.getZr().newRandomElement().getImmutable();
            this.pk = g.powZn(sk).getImmutable();
        }
    }

    /**
     * Data block class - corresponds to 'Block' in the paper
     */
    static class DataBlock {
        int index;
        Element data;  // m_j ﹋ Zq
        Element tag;   // 考_j ﹋ G1

        DataBlock(int index) {
            this.index = index;
            this.data = pairing.getZr().newRandomElement().getImmutable();
        }
    }

    /**
     * Challenge type - corresponds to 'Challenge' in the paper
     */
    static class Challenge {
        int blockIndex;
        Element coefficient;  // v_j ﹋ Zq

        Challenge(int blockIndex) {
            this.blockIndex = blockIndex;
            this.coefficient = pairing.getZr().newRandomElement().getImmutable();
        }
    }

    public static void main(String[] args) {
        // Initializing pairing environment
        System.out.println("========================================");
        System.out.println("Paper Full Realistic Reproduction Experiment");
        System.out.println("========================================");
        System.out.println("Initializing pairing environment...");

        pairing = PairingFactory.getPairing("a.properties");
        g = pairing.getG1().newRandomElement().getImmutable();
        u = pairing.getG1().newRandomElement().getImmutable();

        System.out.println("? Pairing Type: Type A");
        System.out.println("? G1 element size: " + g.getLengthInBytes() + " bytes");
        System.out.println("? Zq element size: " + pairing.getZr().newRandomElement().getLengthInBytes() + " bytes");
        System.out.println("? Group hierarchy q: " + pairing.getZr().getOrder().bitLength() + " bits\n");

        System.out.println("========================================");
        System.out.println("Experiment 1: The Impact of the Number of Blocks and Challenges on Performance");
        System.out.println("Set number of owners n = 10");
        System.out.println("========================================");
        runExperiment1();

        System.out.println("\n========================================");
        System.out.println("Experiment 2: How the Number of Owners Affects Performance");
        System.out.println("Fixed number of data blocks N = 200");
        System.out.println("========================================");
        runExperiment2();
    }


    static Owner keyGen(int id) {
        return new Owner(id);
    }


    static Element keyAggregation(List<Owner> owners) {
        Element apk = pairing.getG1().newOneElement();


        StringBuilder pkList = new StringBuilder();
        for (Owner owner : owners) {
            pkList.append(owner.pk.toString());
        }

        //  apk = ﹊ pk_i^{h_i}
        for (Owner owner : owners) {
            // h_i = H(pk_i, pk_1, ..., pk_n)
            Element hi = hashToZr(owner.pk.toString() + pkList.toString());
            apk = apk.mul(owner.pk.powZn(hi));
        }

        return apk.getImmutable();
    }


    static Element aggregateSecretKey(List<Owner> owners) {
        Element skAgg = pairing.getZr().newZeroElement();


        StringBuilder pkList = new StringBuilder();
        for (Owner owner : owners) {
            pkList.append(owner.pk.toString());
        }

        // sk_agg = ﹉ sk_i ℅ h_i
        for (Owner owner : owners) {
            Element hi = hashToZr(owner.pk.toString() + pkList.toString());
            skAgg = skAgg.add(owner.sk.mul(hi));
        }

        return skAgg.getImmutable();
    }


    static double tagGen(List<DataBlock> blocks, Element skAgg) {
        long start = System.nanoTime();

        for (DataBlock block : blocks) {
            // H(j) - Hash the block index to G1
            Element hj = hashToG1(String.valueOf(block.index));

            // u^{m_j}
            Element umj = u.powZn(block.data);

            // 考_j = (H(j) ﹞ u^{m_j})^{sk_agg}
            block.tag = hj.mul(umj).powZn(skAgg).getImmutable();
        }

        long end = System.nanoTime();
        return (end - start) / 1e9;
    }


    static class AuditProof {
        Element mu;     // 米 ﹋ Zq
        Element sigma;  // 考 ﹋ G1

        AuditProof(Element mu, Element sigma) {
            this.mu = mu;
            this.sigma = sigma;
        }
    }

    static double auditProofGen(List<Challenge> challenges, List<DataBlock> blocks, AuditProof[] proof) {
        long start = System.nanoTime();

        Element mu = pairing.getZr().newZeroElement();
        Element sigma = pairing.getG1().newOneElement();

        for (Challenge chal : challenges) {
            DataBlock block = blocks.get(chal.blockIndex);

            // 米 = ﹉ v_j ℅ m_j
            mu = mu.add(chal.coefficient.mul(block.data));

            // 考 = ﹊ 考_j^{v_j}
            sigma = sigma.mul(block.tag.powZn(chal.coefficient));
        }

        proof[0] = new AuditProof(mu.getImmutable(), sigma.getImmutable());

        long end = System.nanoTime();
        return (end - start) / 1e9;
    }


    static double auditVerify(AuditProof proof, List<Challenge> challenges, Element apk, boolean[] result) {
        long start = System.nanoTime();

        // e(考, g)
        Element leftPairing = pairing.pairing(proof.sigma, g);

        //  ﹊_{j﹋C} H(j)^{v_j}
        Element rightG1 = pairing.getG1().newOneElement();
        for (Challenge chal : challenges) {
            Element hj = hashToG1(String.valueOf(chal.blockIndex));
            rightG1 = rightG1.mul(hj.powZn(chal.coefficient));
        }

        // 傚眕 u^米
        rightG1 = rightG1.mul(u.powZn(proof.mu));

        // 衵耜ㄩe(﹊ H(j)^{v_j} ﹞ u^米, apk)
        Element rightPairing = pairing.pairing(rightG1, apk);


        result[0] = leftPairing.isEqual(rightPairing);

        long end = System.nanoTime();
        return (end - start) / 1e9;
    }


    static double ownershipTransfer(List<DataBlock> blocks, Element skOld, Element skNew) {
        long start = System.nanoTime();

        //  TF = sk_new / sk_old
        Element TF = skNew.div(skOld);

        //  考'_j = 考_j^{TF}
        for (DataBlock block : blocks) {
            block.tag = block.tag.powZn(TF).getImmutable();
        }

        long end = System.nanoTime();
        return (end - start) / 1e9;
    }


    static Element hashToZr(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] hash = md.digest(input.getBytes());
            return pairing.getZr().newElementFromHash(hash, 0, hash.length).getImmutable();
        } catch (Exception e) {
            throw new RuntimeException("Hash function error", e);
        }
    }


    static Element hashToG1(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] hash = md.digest(input.getBytes());
            return pairing.getG1().newElementFromHash(hash, 0, hash.length).getImmutable();
        } catch (Exception e) {
            throw new RuntimeException("Hash function error", e);
        }
    }


    static void runExperiment1() {
        int[] blockCounts = {100, 200, 300, 400, 500, 600, 700, 800, 900, 1000};
        int[] challengeCounts = {10, 20, 30, 40, 50, 60, 70, 80, 90, 100};
        int numOwners = 10;

        System.out.printf("%-10s%-10s%-15s%-15s%-15s%-15s%-10s\n",
                "Number of chunks", "Number of Challenges", "TagGen(s)", "ProofGen(s)", "Verify(s)", "Transfer(s)", "Audit results");
        System.out.println("--------------------------------------------------------------------------------");

        for (int i = 0; i < blockCounts.length; i++) {
            int N = blockCounts[i];
            int c = challengeCounts[i];


            List<Owner> owners = new ArrayList<>();
            for (int j = 0; j < numOwners; j++) {
                owners.add(keyGen(j));
            }


            Element apk = keyAggregation(owners);
            Element skAgg = aggregateSecretKey(owners);


            List<DataBlock> blocks = new ArrayList<>();
            for (int j = 0; j < N; j++) {
                blocks.add(new DataBlock(j));
            }


            double tagTime = tagGen(blocks, skAgg);


            List<Challenge> challenges = new ArrayList<>();
            for (int j = 0; j < c; j++) {
                challenges.add(new Challenge(j));
            }


            AuditProof[] proof = new AuditProof[1];
            double proofTime = auditProofGen(challenges, blocks, proof);


            boolean[] verifyResult = new boolean[1];
            double verifyTime = auditVerify(proof[0], challenges, apk, verifyResult);


            Element skNew = pairing.getZr().newRandomElement();
            double transferTime = ownershipTransfer(blocks, skAgg, skNew);

            String result = verifyResult[0] ? "Success" : "Failure";

            System.out.printf("%-10d%-10d%-15.6f%-15.6f%-15.6f%-15.6f%-10s\n",
                    N, c, tagTime, proofTime, verifyTime, transferTime, result);
        }
    }


    static void runExperiment2() {
        int fixedBlocks = 200;
        int[] ownerCounts = {5, 10, 15, 20, 25, 30, 35, 40, 45, 50};

        System.out.printf("%-10s%-20s%-20s\n", "Number of people", "TagGen(s)", "Transfer(s)");
        System.out.println("--------------------------------------------------");

        for (int n : ownerCounts) {

            List<Owner> owners = new ArrayList<>();
            for (int j = 0; j < n; j++) {
                owners.add(keyGen(j));
            }


            Element skAgg = aggregateSecretKey(owners);


            List<DataBlock> blocks = new ArrayList<>();
            for (int j = 0; j < fixedBlocks; j++) {
                blocks.add(new DataBlock(j));
            }


            double tagTime = tagGen(blocks, skAgg);


            Element skNew = pairing.getZr().newRandomElement();
            double transferTime = ownershipTransfer(blocks, skAgg, skNew);

            System.out.printf("%-10d%-20.6f%-20.6f\n", n, tagTime, transferTime);
        }
    }
}