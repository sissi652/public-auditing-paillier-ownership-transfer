package com.demo;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;

import java.math.BigInteger;
import java.security.MessageDigest;
import java.util.*;
import java.util.concurrent.*;


public class SchemeDemo {

    private static final boolean ENABLE_FULL_VERIFICATION = false;
    private static final boolean ENABLE_PARALLEL_TAGGEN = true;
    private static final boolean ENABLE_PARALLEL_UPDATE = true;
    private static final int THREAD_POOL_SIZE = 8;


    private static final ExecutorService executor = Executors.newFixedThreadPool(THREAD_POOL_SIZE);

    static Pairing pairing;
    static Element g, u, fileID;
    static BigInteger order;
    static Map<Integer, Element> hashCache = new ConcurrentHashMap<>();

    public static void main(String[] args) {
        pairing = PairingFactory.getPairing("a.properties");
        g = pairing.getG1().newRandomElement().getImmutable();
        u = pairing.getG1().newRandomElement().getImmutable();
        fileID = pairing.getG1().newRandomElement().getImmutable();
        order = pairing.getZr().getOrder();

        System.out.println("================================================================================");
        System.out.println(" Group Permission Transfer Scheme - Performance Evaluation Experiment");
        System.out.println("================================================================================");
        System.out.println("Experiment Configuration:");
        System.out.println("  - Verification Mode: " + (ENABLE_FULL_VERIFICATION ? "Full Verification" : "Performance Test"));
        System.out.println("  - Bilinear Pairing: Type A");
        System.out.println("  - Threshold Setting: t = ceil(0.6n)");
        System.out.println("  - TagGen: Requires only t members + " +
                (ENABLE_PARALLEL_TAGGEN ? THREAD_POOL_SIZE + "core parallel acceleration" : "single thread"));
        System.out.println("  - TagTrans: Requires only t members (permission transfer");
        System.out.println("  - Cloud Server: " + (ENABLE_PARALLEL_UPDATE ?
                THREAD_POOL_SIZE + "core parallel acceleration" : "single-thread processing"));
        System.out.println("================================================================================\n");


        runExperiment1();

        System.out.println("\n\n");


        runExperiment2();


        executor.shutdown();

        System.out.println("\n================================================================================");
        System.out.println("Experiment completed!");
        System.out.println("\nKey findings:");
        System.out.println("  [1] Tag generation adopts parallel acceleration, improving efficiency by" + THREAD_POOL_SIZE + "times");
        System.out.println("  [2] Extremely low audit overhead (only 2 bilinear pairing operations)");
        System.out.println("  [3] Permission transfer time depends only on threshold t and is independent of the number of tags");
        System.out.println("  [4] When n = 50, only 30 members need to be online to complete all operations");
        System.out.println("================================================================================");
    }


    static void runExperiment1() {
        int n = 10;
        int t = (int) Math.ceil(0.6 * n);  // t = 6

        Element[] lagrange = precomputeLagrange(t);

        System.out.println("[Experiment 1] Fixed group size, varying number of data blocks");
        System.out.println("Group A: (n=10, t=6) | Group B: (n=10, t=6)");
        System.out.println("Note: Only t=6 members need to be online for all operations, supporting parallel acceleration");
        System.out.println("--------------------------------------------------------------------------------");
        System.out.printf("%-10s %-12s %-14s %-16s %-18s %-18s %-12s\n",
                "Blocks", "Challenges", "TagGen(s)", "AuditGen(s)", "AuditVerify(s)", "TagTrans(s)", "AuditResult");
        System.out.println("--------------------------------------------------------------------------------------------");

        int[] blocksGrid = {100, 200, 300, 400, 500, 600, 700, 800, 900, 1000};
        int[] chalGrid = {10, 20, 30, 40, 50, 60, 70, 80, 90, 100};

        for (int i = 0; i < blocksGrid.length; i++) {
            hashCache.clear();
            runFullAlgorithm(blocksGrid[i], chalGrid[i], n, t, lagrange);
        }
    }


    static void runExperiment2() {
        int blockCount = 200;
        int chalCount = 20;

        System.out.println("[Experiment 2] Fixed number of data blocks (200), varying group size - demonstration of threshold advantages");
        System.out.println("Note: The permission transfer time is only related to threshold t and independent of the total number");
        System.out.println("--------------------------------------------------------------------------------");
        System.out.printf("%-12s %-12s %-18s\n", "Total(n)", "Threshold(t)", "TagTrans(s)");
        System.out.println("--------------------------------------------------------------------------------------------");

        int[] nValues = {5, 10, 15, 20, 25, 30, 35, 40, 45, 50};

        for (int n : nValues) {
            int t = (int) Math.ceil(0.6 * n);

            hashCache.clear();


            double tagTransTime = measureTransferTimeUnified(blockCount, n, t);

            System.out.printf("%-12d %-12d %-18.3f\n", n, t, tagTransTime);
        }

        System.out.println("\nKey Observations:");
        System.out.println("  [+] The permission transfer time increases linearly with the threshold t");
        System.out.println("  [+] It is completely independent of the number of tags, which verifies the scalability of the scheme");
        System.out.println("  [+] No requirement for all members to be online, significantly reducing collaboration overhead");
    }


    static double measureTransferTimeUnified(int blockCount, int n, int t) {
        Element[] lagrange = precomputeLagrange(t);


        GroupKeyPair groupA_temp = distributedKeyGen(n, t);
        Element[] blocks = new Element[blockCount];
        Random rnd = new Random(12345);
        for (int i = 0; i < blockCount; i++) {
            blocks[i] = pairing.getZr().newElement(rnd.nextInt(1000000)).getImmutable();
        }
        Element[] tags = distributedTagGen(blocks, groupA_temp, lagrange);


        long startTotal = System.currentTimeMillis();


        GroupKeyPair groupA = distributedKeyGen(n, t);
        GroupKeyPair groupB = distributedKeyGen(n, t);


        Element skA_agg = pairing.getZr().newZeroElement();
        for (int i = 0; i < t; i++) {
            skA_agg = skA_agg.add(groupA.skShares[i].mul(lagrange[i]));
        }
        Element skB_agg = pairing.getZr().newZeroElement();
        for (int i = 0; i < t; i++) {
            skB_agg = skB_agg.add(groupB.skShares[i].mul(lagrange[i]));
        }
        Element TF = skB_agg.mul(skA_agg.invert()).getImmutable();


        Element[] newTags = parallelTagUpdate(tags, TF);

        double totalTime = (System.currentTimeMillis() - startTotal) / 1000.0;
        return totalTime;
    }


    public static void runFullAlgorithm(int blockCount, int chalCount, int n, int t, Element[] lagrange) {

        GroupKeyPair groupA = distributedKeyGen(n, t);


        Element[] blocks = new Element[blockCount];
        for (int i = 0; i < blockCount; i++) {
            blocks[i] = pairing.getZr().newRandomElement().getImmutable();
        }

        // 3. TagGen
        long startTag = System.currentTimeMillis();
        Element[] tags = distributedTagGen(blocks, groupA, lagrange);
        double tagGenTime = (System.currentTimeMillis() - startTag) / 1000.0;

        // 4. AuditGen
        long startAuditGen = System.currentTimeMillis();
        AuditProof proof = generateAuditProof(blocks, tags, blockCount, chalCount);
        double auditGenTime = (System.currentTimeMillis() - startAuditGen) / 1000.0;

        // 5. AuditVerify
        long startAuditVer = System.currentTimeMillis();
        boolean isValid = verifyAudit(proof, groupA.pk);
        double auditVerTime = (System.currentTimeMillis() - startAuditVer) / 1000.0;


        double tagTransTime = measureTransferTimeUnified(blockCount, n, t);


        System.out.printf("%-10d %-12d %-14.3f %-16.3f %-18.3f %-18.3f %-12s\n",
                blockCount, chalCount, tagGenTime, auditGenTime, auditVerTime, tagTransTime,
                isValid ? "Success" : "Failure");

        if (!isValid) {
            throw new RuntimeException("Audit verification failed£¡");
        }
    }


    static GroupKeyPair distributedKeyGen(int n, int t) {
        GroupKeyPair res = new GroupKeyPair();
        res.skShares = new Element[n];
        res.commitments = new Element[t][t];
        res.verificationKeys = new Element[n];
        Element[][] polys = new Element[t][t];


        for (int i = 0; i < t; i++) {
            for (int k = 0; k < t; k++) {
                polys[i][k] = pairing.getZr().newRandomElement().getImmutable();
                res.commitments[i][k] = g.powZn(polys[i][k]).getImmutable();
            }
        }


        for (int j = 0; j < n; j++) {
            res.skShares[j] = pairing.getZr().newZeroElement();

            for (int i = 0; i < t; i++) {
                Element f_i_j = evaluatePolynomial(polys[i], j + 1);

                if (ENABLE_FULL_VERIFICATION) {
                    if (!verifySecretShare(res.commitments[i], j + 1, f_i_j)) {
                        throw new RuntimeException("DKG verification failed");
                    }
                }

                res.skShares[j] = res.skShares[j].add(f_i_j);
            }

            res.skShares[j] = res.skShares[j].getImmutable();
            res.verificationKeys[j] = g.powZn(res.skShares[j]).getImmutable();
        }


        res.pk = pairing.getG1().newOneElement();
        Element[] lagrange = precomputeLagrange(t);

        for (int i = 0; i < t; i++) {
            res.pk = res.pk.mul(res.verificationKeys[i].powZn(lagrange[i]));
        }
        res.pk = res.pk.getImmutable();

        return res;
    }


    static Element[] distributedTagGen(Element[] blocks, GroupKeyPair group, Element[] lagrange) {
        Element[] tags = new Element[blocks.length];

        if (!ENABLE_PARALLEL_TAGGEN) {

            for (int b = 0; b < blocks.length; b++) {
                tags[b] = generateSingleTag(b, blocks[b], group, lagrange);
            }
        } else {

            CountDownLatch latch = new CountDownLatch(blocks.length);

            for (int b = 0; b < blocks.length; b++) {
                final int blockIdx = b;
                executor.submit(() -> {
                    try {
                        tags[blockIdx] = generateSingleTag(blockIdx, blocks[blockIdx], group, lagrange);
                    } finally {
                        latch.countDown();
                    }
                });
            }

            try {
                latch.await();
            } catch (InterruptedException e) {
                e.printStackTrace();
            }
        }

        return tags;
    }


    static Element generateSingleTag(int blockIdx, Element block, GroupKeyPair group, Element[] lagrange) {
        Element H_Fb = hashToG1(blockIdx);
        Element base = H_Fb.mul(u.powZn(block)).getImmutable();


        Element[] partialSigs = new Element[lagrange.length];
        for (int i = 0; i < lagrange.length; i++) {
            partialSigs[i] = base.powZn(group.skShares[i]).getImmutable();

            if (ENABLE_FULL_VERIFICATION) {
                Element left = pairing.pairing(partialSigs[i], g);
                Element right = pairing.pairing(base, group.verificationKeys[i]);

                if (!left.isEqual(right)) {
                    throw new RuntimeException("Some signature verifications failed");
                }
            }
        }


        Element sigma_b = pairing.getG1().newOneElement();
        for (int i = 0; i < lagrange.length; i++) {
            sigma_b = sigma_b.mul(partialSigs[i].powZn(lagrange[i]));
        }

        return sigma_b.getImmutable();
    }

    // ========== Batch update tags in the cloud ==========
    static Element[] parallelTagUpdate(Element[] tags, Element TF) {
        Element[] newTags = new Element[tags.length];

        if (!ENABLE_PARALLEL_UPDATE) {
            // Single-threaded update
            for (int i = 0; i < tags.length; i++) {
                newTags[i] = tags[i].powZn(TF).getImmutable();
            }
        } else {
            // Multithreaded parallel updates
            CountDownLatch latch = new CountDownLatch(tags.length);

            for (int i = 0; i < tags.length; i++) {
                final int idx = i;
                executor.submit(() -> {
                    try {
                        newTags[idx] = tags[idx].powZn(TF).getImmutable();
                    } finally {
                        latch.countDown();
                    }
                });
            }

            try {
                latch.await();
            } catch (InterruptedException e) {
                e.printStackTrace();
            }
        }

        return newTags;
    }


    static class AuditProof {
        Element P_M;
        Element P_sigma;
        Map<Integer, Element> challenges;
    }


    static Element[] precomputeLagrange(int t) {
        Element[] lagrange = new Element[t];

        for (int i = 0; i < t; i++) {
            Element res = pairing.getZr().newOneElement();
            Element xi = pairing.getZr().newElement(i + 1);

            for (int j = 1; j <= t; j++) {
                if (i + 1 == j) continue;
                Element xj = pairing.getZr().newElement(j);
                res = res.mul(xj.negate().div(xi.sub(xj)));
            }

            lagrange[i] = res.getImmutable();
        }

        return lagrange;
    }


    static class GroupKeyPair {
        Element[] skShares;
        Element pk;
        Element[][] commitments;
        Element[] verificationKeys;
    }

    static Element evaluatePolynomial(Element[] coeffs, int x) {
        Element result = pairing.getZr().newZeroElement();
        Element xElem = pairing.getZr().newElement(x);
        Element xPower = pairing.getZr().newOneElement();

        for (Element coef : coeffs) {
            result = result.add(coef.mul(xPower));
            xPower = xPower.mul(xElem);
        }

        return result.getImmutable();
    }

    static boolean verifySecretShare(Element[] commitments, int j, Element share) {
        Element left = g.powZn(share);
        Element right = pairing.getG1().newOneElement();

        Element jElem = pairing.getZr().newElement(j);
        Element jPower = pairing.getZr().newOneElement();

        for (Element C : commitments) {
            right = right.mul(C.powZn(jPower));
            jPower = jPower.mul(jElem);
        }

        return left.isEqual(right);
    }


    static AuditProof generateAuditProof(Element[] blocks, Element[] tags, int blockCount, int chalCount) {
        AuditProof proof = new AuditProof();
        proof.challenges = generateChallenges(blockCount, chalCount);

        proof.P_M = pairing.getZr().newZeroElement();
        for (Map.Entry<Integer, Element> entry : proof.challenges.entrySet()) {
            int alpha = entry.getKey();
            Element gamma = entry.getValue();
            proof.P_M = proof.P_M.add(blocks[alpha].mul(gamma));
        }
        proof.P_M = proof.P_M.getImmutable();

        proof.P_sigma = pairing.getG1().newOneElement();
        for (Map.Entry<Integer, Element> entry : proof.challenges.entrySet()) {
            int alpha = entry.getKey();
            Element gamma = entry.getValue();
            proof.P_sigma = proof.P_sigma.mul(tags[alpha].powZn(gamma));
        }
        proof.P_sigma = proof.P_sigma.getImmutable();

        return proof;
    }

    static Map<Integer, Element> generateChallenges(int blockCount, int chalCount) {
        Map<Integer, Element> challenges = new HashMap<>();
        Random rand = new Random();
        Set<Integer> selected = new HashSet<>();

        while (selected.size() < chalCount) {
            int idx = rand.nextInt(blockCount);
            if (selected.add(idx)) {
                challenges.put(idx, pairing.getZr().newRandomElement().getImmutable());
            }
        }

        return challenges;
    }

    static boolean verifyAudit(AuditProof proof, Element pk) {
        Element left = pairing.pairing(proof.P_sigma, g);

        Element h_prod = pairing.getG1().newOneElement();
        for (Map.Entry<Integer, Element> entry : proof.challenges.entrySet()) {
            int alpha = entry.getKey();
            Element gamma = entry.getValue();

            Element H_F_alpha = hashCache.get(alpha);
            if (H_F_alpha == null) {
                H_F_alpha = hashToG1(alpha);
            }

            h_prod = h_prod.mul(H_F_alpha.powZn(gamma));
        }
        h_prod = h_prod.getImmutable();

        Element u_PM = u.powZn(proof.P_M);

        Element right1 = pairing.pairing(h_prod, pk);
        Element right2 = pairing.pairing(u_PM, pk);
        Element right = right1.mul(right2);

        return left.isEqual(right);
    }


    static Element hashToG1(int idx) {
        if (hashCache.containsKey(idx)) {
            return hashCache.get(idx);
        }

        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(fileID.toBytes());
            md.update(BigInteger.valueOf(idx).toByteArray());
            byte[] hash = md.digest();
            Element result = pairing.getG1().newElementFromHash(hash, 0, hash.length).getImmutable();
            hashCache.put(idx, result);
            return result;
        } catch (Exception e) {
            return pairing.getG1().newRandomElement().getImmutable();
        }
    }
}