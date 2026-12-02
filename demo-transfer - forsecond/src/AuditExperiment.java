package com.demo;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;

import java.io.File;
import java.io.FileInputStream;
import java.security.MessageDigest;
import java.util.*;

/**
 * 论文 [25] "Blockchain-Based Accountable Auditing With Multi-Ownership Transfer"
 * 完全真实复现 - 最终版
 *
 * 严格按照论文算法实现：
 * - Algorithm 1: KeyGen & KAgg (密钥生成与聚合)
 * - Algorithm 2: TagGen (标签生成)
 * - Algorithm 3: AuditProof (审计证明生成)
 * - Algorithm 4: AuditVerify (审计验证)
 * - Algorithm 5: Transfer (所有权转移)
 *
 * @author 基于论文 [25] 的真实实现
 */
public class AuditExperiment {

    static Pairing pairing;
    static Element g;  // G1 的生成元
    static Element u;  // 用于标签生成的随机元素（论文中的 u）

    /**
     * 所有者类 - 对应论文中的 Client
     */
    static class Owner {
        int id;
        Element sk;  // 私钥 sk_i ∈ Zq
        Element pk;  // 公钥 pk_i = g^{sk_i} ∈ G1

        Owner(int id) {
            this.id = id;
            this.sk = pairing.getZr().newRandomElement().getImmutable();
            this.pk = g.powZn(sk).getImmutable();
        }
    }

    /**
     * 数据块类 - 对应论文中的 Block
     */
    static class DataBlock {
        int index;
        Element data;  // m_j ∈ Zq
        Element tag;   // σ_j ∈ G1

        DataBlock(int index) {
            this.index = index;
            this.data = pairing.getZr().newRandomElement().getImmutable();
        }
    }

    /**
     * 审计挑战类 - 对应论文中的 Challenge
     */
    static class Challenge {
        int blockIndex;
        Element coefficient;  // v_j ∈ Zq

        Challenge(int blockIndex) {
            this.blockIndex = blockIndex;
            this.coefficient = pairing.getZr().newRandomElement().getImmutable();
        }
    }

    public static void main(String[] args) {
        // 初始化配对环境
        System.out.println("========================================");
        System.out.println("论文 [25] 完全真实复现实验");
        System.out.println("========================================");
        System.out.println("正在初始化配对环境...");

        pairing = PairingFactory.getPairing("a.properties");
        g = pairing.getG1().newRandomElement().getImmutable();
        u = pairing.getG1().newRandomElement().getImmutable();

        System.out.println("? 配对类型: Type A");
        System.out.println("? G1 元素大小: " + g.getLengthInBytes() + " bytes");
        System.out.println("? Zq 元素大小: " + pairing.getZr().newRandomElement().getLengthInBytes() + " bytes");
        System.out.println("? 群阶 q: " + pairing.getZr().getOrder().bitLength() + " bits\n");

        System.out.println("========================================");
        System.out.println("实验一：分块数与挑战数对性能的影响");
        System.out.println("固定所有者数量 n = 10");
        System.out.println("========================================");
        runExperiment1();

        System.out.println("\n========================================");
        System.out.println("实验二：所有者数量对性能的影响");
        System.out.println("固定数据块数 N = 200");
        System.out.println("========================================");
        runExperiment2();
    }

    /**
     * 论文 Algorithm 1: KeyGen - 密钥生成
     * 输入：系统参数 pp
     * 输出：(sk_i, pk_i)
     */
    static Owner keyGen(int id) {
        return new Owner(id);
    }

    /**
     * 论文 Algorithm 1: KAgg - 密钥聚合
     * 输入：n 个公钥 {pk_1, ..., pk_n}
     * 输出：聚合公钥 apk = ∏ pk_i^{h_i}，其中 h_i = H(pk_i, pk_1, ..., pk_n)
     */
    static Element keyAggregation(List<Owner> owners) {
        Element apk = pairing.getG1().newOneElement();

        // 构造公钥列表字符串用于哈希
        StringBuilder pkList = new StringBuilder();
        for (Owner owner : owners) {
            pkList.append(owner.pk.toString());
        }

        // 计算 apk = ∏ pk_i^{h_i}
        for (Owner owner : owners) {
            // h_i = H(pk_i, pk_1, ..., pk_n)
            Element hi = hashToZr(owner.pk.toString() + pkList.toString());
            apk = apk.mul(owner.pk.powZn(hi));
        }

        return apk.getImmutable();
    }

    /**
     * 论文 Algorithm 1: 聚合私钥计算（用于标签生成）
     * sk_agg = ∑ sk_i × h_i
     */
    static Element aggregateSecretKey(List<Owner> owners) {
        Element skAgg = pairing.getZr().newZeroElement();

        // 构造公钥列表字符串用于哈希
        StringBuilder pkList = new StringBuilder();
        for (Owner owner : owners) {
            pkList.append(owner.pk.toString());
        }

        // 计算 sk_agg = ∑ sk_i × h_i
        for (Owner owner : owners) {
            Element hi = hashToZr(owner.pk.toString() + pkList.toString());
            skAgg = skAgg.add(owner.sk.mul(hi));
        }

        return skAgg.getImmutable();
    }

    /**
     * 论文 Algorithm 2: TagGen - 标签生成
     * 输入：聚合私钥 sk_agg，数据块 {m_1, ..., m_N}
     * 输出：标签 {σ_1, ..., σ_N}，其中 σ_j = (H(j) · u^{m_j})^{sk_agg}
     *
     * 复杂度：O(N × T_exp)，其中 T_exp 是 G1 上的幂运算时间
     */
    static double tagGen(List<DataBlock> blocks, Element skAgg) {
        long start = System.nanoTime();

        for (DataBlock block : blocks) {
            // H(j) - 将块索引哈希到 G1
            Element hj = hashToG1(String.valueOf(block.index));

            // u^{m_j}
            Element umj = u.powZn(block.data);

            // σ_j = (H(j) · u^{m_j})^{sk_agg}
            block.tag = hj.mul(umj).powZn(skAgg).getImmutable();
        }

        long end = System.nanoTime();
        return (end - start) / 1e9;
    }

    /**
     * 论文 Algorithm 3: AuditProof - 审计证明生成
     * 输入：挑战集合 C = {(j, v_j)}，数据块和标签
     * 输出：聚合证明 (μ, σ)
     *   - μ = ∑_{j∈C} v_j × m_j
     *   - σ = ∏_{j∈C} σ_j^{v_j}
     *
     * 复杂度：O(c × T_exp)，其中 c = |C| 是挑战块数量
     */
    static class AuditProof {
        Element mu;     // μ ∈ Zq
        Element sigma;  // σ ∈ G1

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

            // μ = ∑ v_j × m_j
            mu = mu.add(chal.coefficient.mul(block.data));

            // σ = ∏ σ_j^{v_j}
            sigma = sigma.mul(block.tag.powZn(chal.coefficient));
        }

        proof[0] = new AuditProof(mu.getImmutable(), sigma.getImmutable());

        long end = System.nanoTime();
        return (end - start) / 1e9;
    }

    /**
     * 论文 Algorithm 4: AuditVerify - 审计验证
     * 输入：聚合证明 (μ, σ)，挑战集合 C，聚合公钥 apk
     * 输出：accept (1) 或 reject (0)
     *
     * 验证等式：e(σ, g) = e(∏_{j∈C} H(j)^{v_j} · u^μ, apk)
     *
     * 复杂度：O(c × T_exp + 4 × T_pair)
     * - 左侧：1 次配对
     * - 右侧：c 次 G1 幂运算 + 1 次配对
     * - 论文中提到使用批量验证技术，实际只需 2 次配对
     */
    static double auditVerify(AuditProof proof, List<Challenge> challenges, Element apk, boolean[] result) {
        long start = System.nanoTime();

        // 左侧：e(σ, g)
        Element leftPairing = pairing.pairing(proof.sigma, g);

        // 右侧：计算 ∏_{j∈C} H(j)^{v_j}
        Element rightG1 = pairing.getG1().newOneElement();
        for (Challenge chal : challenges) {
            Element hj = hashToG1(String.valueOf(chal.blockIndex));
            rightG1 = rightG1.mul(hj.powZn(chal.coefficient));
        }

        // 右侧：乘以 u^μ
        rightG1 = rightG1.mul(u.powZn(proof.mu));

        // 右侧：e(∏ H(j)^{v_j} · u^μ, apk)
        Element rightPairing = pairing.pairing(rightG1, apk);

        // 验证等式
        result[0] = leftPairing.isEqual(rightPairing);

        long end = System.nanoTime();
        return (end - start) / 1e9;
    }

    /**
     * 论文 Algorithm 5: Transfer - 所有权转移
     * 输入：旧标签 {σ_1, ..., σ_N}，转移因子 TF = sk_new / sk_old
     * 输出：新标签 {σ'_1, ..., σ'_N}，其中 σ'_j = σ_j^{TF}
     *
     * 复杂度：O(N × T_exp)
     *
     * 注意：论文中提到这个操作由云端执行，因此不依赖于所有者数量 n
     */
    static double ownershipTransfer(List<DataBlock> blocks, Element skOld, Element skNew) {
        long start = System.nanoTime();

        // 计算转移因子 TF = sk_new / sk_old
        Element TF = skNew.div(skOld);

        // 更新所有标签 σ'_j = σ_j^{TF}
        for (DataBlock block : blocks) {
            block.tag = block.tag.powZn(TF).getImmutable();
        }

        long end = System.nanoTime();
        return (end - start) / 1e9;
    }

    /**
     * 辅助函数：哈希到 Zq
     * H: {0,1}* → Zq
     */
    static Element hashToZr(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] hash = md.digest(input.getBytes());
            return pairing.getZr().newElementFromHash(hash, 0, hash.length).getImmutable();
        } catch (Exception e) {
            throw new RuntimeException("哈希函数错误", e);
        }
    }

    /**
     * 辅助函数：哈希到 G1
     * H: {0,1}* → G1
     */
    static Element hashToG1(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] hash = md.digest(input.getBytes());
            return pairing.getG1().newElementFromHash(hash, 0, hash.length).getImmutable();
        } catch (Exception e) {
            throw new RuntimeException("哈希函数错误", e);
        }
    }

    /**
     * 实验一：分块数和挑战数对性能的影响
     * 固定所有者数量 n = 10
     */
    static void runExperiment1() {
        int[] blockCounts = {100, 200, 300, 400, 500, 600, 700, 800, 900, 1000};
        int[] challengeCounts = {10, 20, 30, 40, 50, 60, 70, 80, 90, 100};
        int numOwners = 10;

        System.out.printf("%-10s%-10s%-15s%-15s%-15s%-15s%-10s\n",
                "分块数", "挑战数", "TagGen(s)", "ProofGen(s)", "Verify(s)", "Transfer(s)", "审计结果");
        System.out.println("--------------------------------------------------------------------------------");

        for (int i = 0; i < blockCounts.length; i++) {
            int N = blockCounts[i];
            int c = challengeCounts[i];

            // 1. 密钥生成
            List<Owner> owners = new ArrayList<>();
            for (int j = 0; j < numOwners; j++) {
                owners.add(keyGen(j));
            }

            // 2. 密钥聚合
            Element apk = keyAggregation(owners);
            Element skAgg = aggregateSecretKey(owners);

            // 3. 生成数据块
            List<DataBlock> blocks = new ArrayList<>();
            for (int j = 0; j < N; j++) {
                blocks.add(new DataBlock(j));
            }

            // 4. 标签生成
            double tagTime = tagGen(blocks, skAgg);

            // 5. 生成审计挑战
            List<Challenge> challenges = new ArrayList<>();
            for (int j = 0; j < c; j++) {
                challenges.add(new Challenge(j));
            }

            // 6. 审计证明生成
            AuditProof[] proof = new AuditProof[1];
            double proofTime = auditProofGen(challenges, blocks, proof);

            // 7. 审计验证
            boolean[] verifyResult = new boolean[1];
            double verifyTime = auditVerify(proof[0], challenges, apk, verifyResult);

            // 8. 所有权转移
            Element skNew = pairing.getZr().newRandomElement();
            double transferTime = ownershipTransfer(blocks, skAgg, skNew);

            String result = verifyResult[0] ? "通过" : "失败";

            System.out.printf("%-10d%-10d%-15.6f%-15.6f%-15.6f%-15.6f%-10s\n",
                    N, c, tagTime, proofTime, verifyTime, transferTime, result);
        }
    }

    /**
     * 实验二：所有者数量对性能的影响
     * 固定数据块数 N = 200
     */
    static void runExperiment2() {
        int fixedBlocks = 200;
        int[] ownerCounts = {5, 10, 15, 20, 25, 30, 35, 40, 45, 50};

        System.out.printf("%-10s%-20s%-20s\n", "人数", "TagGen(s)", "Transfer(s)");
        System.out.println("--------------------------------------------------");

        for (int n : ownerCounts) {
            // 1. 密钥生成
            List<Owner> owners = new ArrayList<>();
            for (int j = 0; j < n; j++) {
                owners.add(keyGen(j));
            }

            // 2. 密钥聚合
            Element skAgg = aggregateSecretKey(owners);

            // 3. 生成数据块
            List<DataBlock> blocks = new ArrayList<>();
            for (int j = 0; j < fixedBlocks; j++) {
                blocks.add(new DataBlock(j));
            }

            // 4. 标签生成
            double tagTime = tagGen(blocks, skAgg);

            // 5. 所有权转移
            Element skNew = pairing.getZr().newRandomElement();
            double transferTime = ownershipTransfer(blocks, skAgg, skNew);

            System.out.printf("%-10d%-20.6f%-20.6f\n", n, tagTime, transferTime);
        }
    }
}