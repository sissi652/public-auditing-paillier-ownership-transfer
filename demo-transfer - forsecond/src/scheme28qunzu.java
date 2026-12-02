package com.demo;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;
import it.unisa.dia.gas.plaf.jpbc.pairing.parameters.PropertiesParameters;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.*;

/**
 * 论文28完全真实复现 - 最终正确版本
 */
public class scheme28qunzu {

    static Pairing pairing;
    static Element g, v, alpha, P_pub;
    static SecureRandom random = new SecureRandom();

    // ==================== 客户端类 ====================
    static class Client {
        String id;
        Element r_i;
        Element a_i;
        Element gamma_i;
        Element psk_Ui;
        Element pk_Ui;
        Element P_i;

        Element psi_i;
        Element Pi_i;
        Element Y_i;

        Client(String id, List<Element> allR, List<String> allIds, int myIndex) {
            this.id = id;
            this.r_i = allR.get(myIndex);
            this.a_i = pairing.getZr().newRandomElement().getImmutable();
            this.P_i = g.powZn(a_i).getImmutable();

            Element my_r_h1 = r_i.mul(h1(id));
            Element product = pairing.getZr().newOneElement();

            for (int j = 0; j < allIds.size(); j++) {
                if (j != myIndex) {
                    Element other_r_h1 = allR.get(j).mul(h1(allIds.get(j)));
                    Element diff = my_r_h1.sub(other_r_h1);
                    product = product.mul(diff);
                }
            }

            this.gamma_i = pairing.getZr().newOneElement().div(product).getImmutable();
            Element denominator = alpha.add(r_i.mul(h1(id)));
            this.psk_Ui = gamma_i.div(denominator).getImmutable();
            this.pk_Ui = g.powZn(psk_Ui).getImmutable();
        }
    }

    // ==================== 数据块类 ====================
    static class DataBlock {
        int index;
        Element m;
        Element sigma;
        int version;

        DataBlock(int index) {
            this.index = index;
            this.m = pairing.getZr().newRandomElement().getImmutable();
            this.version = 1;
        }
    }

    // ==================== 哈希函数 ====================
    static Element h1(String s) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] hash = md.digest(("H1_"+s).getBytes());
            return pairing.getZr().newElementFromHash(hash, 0, hash.length).getImmutable();
        } catch (Exception e) {
            return pairing.getZr().newZeroElement();
        }
    }

    static Element h2(String s) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] hash = md.digest(("H2_"+s).getBytes());
            return pairing.getG1().newElementFromHash(hash, 0, hash.length).getImmutable();
        } catch (Exception e) {
            return pairing.getG1().newOneElement();
        }
    }

    static Element h3(String s) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] hash = md.digest(("H3_"+s).getBytes());
            return pairing.getZr().newElementFromHash(hash, 0, hash.length).getImmutable();
        } catch (Exception e) {
            return pairing.getZr().newZeroElement();
        }
    }

    // ==================== 系统初始化 ====================
    static void init() {
        PropertiesParameters params = new PropertiesParameters();
        params.put("type", "a");
        params.put("q", "8780710799663312522437781984754049815806883199414208211028653399266475630880222957078625179422662221423155858769582317459277713367317481324925129998224791");
        params.put("h", "12016012264891146079388821366740534204802954401251311822919615131047207289359704531102844802183906537786776");
        params.put("r", "730750818665451621361119245571504901405976559617");
        params.put("exp2", "159");
        params.put("exp1", "107");
        params.put("sign1", "1");
        params.put("sign0", "1");

        pairing = PairingFactory.getPairing(params);
        g = pairing.getG1().newRandomElement().getImmutable();
        v = pairing.getG1().newRandomElement().getImmutable();
        alpha = pairing.getZr().newRandomElement().getImmutable();
        P_pub = g.powZn(alpha).getImmutable();
    }

    // ==================== 计算聚合密钥 ====================
    static Element aggregatedPSK(List<Client> clients) {
        Element psk = pairing.getZr().newZeroElement();
        for (Client c : clients) {
            psk = psk.add(c.psk_Ui);
        }
        return psk.getImmutable();
    }

    static Element aggregatedPK(List<Client> clients) {
        Element psk = aggregatedPSK(clients);
        return g.powZn(psk).getImmutable();
    }

    // ==================== SigGen ====================
    static long sigGen(List<DataBlock> blocks, List<Client> clients, String name) {
        long start = System.nanoTime();

        int n = clients.size();
        Element h2_name = h2(name);

        for (DataBlock block : blocks) {
            List<Element> sigma_list = new ArrayList<>();

            for (int i = 0; i < n; i++) {
                Client client = clients.get(i);

                Element omega_xi = h3(name + "||" + block.index).powZn(client.a_i).getImmutable();

                Element v_power = v.powZn(block.m.mul(client.psk_Ui));
                Element h2_power = h2_name.powZn(omega_xi);
                Element sigma_xi = v_power.mul(h2_power).getImmutable();
                sigma_list.add(sigma_xi);
            }

            Element sigma_x = pairing.getG1().newOneElement();
            for (Element sigma_xi : sigma_list) {
                sigma_x = sigma_x.mul(sigma_xi);
            }

            block.sigma = sigma_x.getImmutable();
        }

        return System.nanoTime() - start;
    }

    // ==================== Transfer-Setup ====================
    static void transferSetup(List<Client> clients) {
        int t = clients.size();

        List<Element> pi_list = new ArrayList<>();
        for (int i = 0; i <= t; i++) {
            pi_list.add(pairing.getZr().newRandomElement().getImmutable());
        }

        Element Pi_product = pairing.getZr().newOneElement();
        for (Element pi : pi_list) {
            Pi_product = Pi_product.mul(pi);
        }

        Element psk = aggregatedPSK(clients);

        for (int i = 0; i < t; i++) {
            Client client = clients.get(i);
            Element pi_i = pi_list.get(i + 1);

            client.psi_i = pi_i.invert().mul(psk).sub(client.psk_Ui).getImmutable();
            client.Pi_i = pi_i.mul(Pi_product).getImmutable();
            client.Y_i = v.powZn(pi_i).getImmutable();
        }
    }

    // ==================== File-Transfer ====================
    static void fileTransfer(DataBlock block, List<Client> oldClients,
                             List<Client> newClients, String name) {
        int n = oldClients.size();
        Client Ut = oldClients.get(n - 1);
        Client Ut_prime = newClients.get(n - 1);

        Element omega_k = pairing.getZr().newZeroElement();
        for (Client client : oldClients) {
            Element omega_ki = h3(name + "||" + block.index).powZn(client.a_i);
            omega_k = omega_k.add(omega_ki);
        }

        Element omega_k_prime = pairing.getZr().newZeroElement();
        for (Client client : newClients) {
            Element omega_ki_prime = h3(name + "||" + block.index).powZn(client.a_i);
            omega_k_prime = omega_k_prime.add(omega_ki_prime);
        }

        Element lambda_t = pairing.getZr().newRandomElement().getImmutable();
        Element lambda_t_prime = pairing.getZr().newRandomElement().getImmutable();

        Element h2_name = h2(name);
        Element H = h2_name.powZn(lambda_t.invert()).getImmutable();
        Element phi_t = lambda_t.mul(Ut.Pi_i).mul(Ut.psi_i.add(Ut.psk_Ui)).getImmutable();
        Element epsilon = h2_name.powZn(omega_k).getImmutable();

        Element phi_t_prime = lambda_t_prime.mul(Ut_prime.Pi_i).mul(Ut_prime.psi_i.add(Ut_prime.psk_Ui)).getImmutable();
        Element epsilon_prime = H.powZn(omega_k_prime.mul(lambda_t_prime)).getImmutable();

        Element P = phi_t_prime.div(phi_t).getImmutable();
        Element temp1 = epsilon_prime.powZn(P.invert());
        Element temp2 = block.sigma.mul(temp1).div(epsilon);
        Element xi_k = temp2.powZn(P).getImmutable();

        Element xi_k_prime = xi_k.powZn(lambda_t).getImmutable();
        Element sigma_k_prime = xi_k_prime.powZn(lambda_t_prime.invert()).getImmutable();

        block.sigma = sigma_k_prime.getImmutable();
        block.version++;
    }

    // ==================== Ownership Transfer ====================
    static long ownershipTransfer(List<DataBlock> blocks, List<Client> oldClients,
                                  List<Client> newClients, String name) {
        long start = System.nanoTime();

        transferSetup(oldClients);
        transferSetup(newClients);

        for (DataBlock block : blocks) {
            fileTransfer(block, oldClients, newClients, name);
        }

        return System.nanoTime() - start;
    }

    // ==================== Auditing ====================
    static long auditGen(List<DataBlock> blocks, Map<Integer, Element> chal, Element[] proof) {
        long start = System.nanoTime();

        Element M = pairing.getZr().newZeroElement();
        Element sigma = pairing.getG1().newOneElement();

        for (Map.Entry<Integer, Element> e : chal.entrySet()) {
            DataBlock b = blocks.get(e.getKey());
            Element tau = e.getValue();

            M = M.add(b.m.mul(tau));
            sigma = sigma.mul(b.sigma.powZn(tau));
        }

        proof[0] = M;
        proof[1] = sigma;
        return System.nanoTime() - start;
    }

    static long auditVerify(Element M, Element sigma, Map<Integer, Element> chal,
                            List<DataBlock> blocks, List<Client> clients, String name, boolean[] res) {
        long start = System.nanoTime();

        Element left = pairing.pairing(sigma, g);

        Element pk = aggregatedPK(clients);
        Element right1 = pairing.pairing(v.powZn(M), pk);

        Element eta_exp = pairing.getZr().newZeroElement();
        for (Map.Entry<Integer, Element> e : chal.entrySet()) {
            int k = e.getKey();
            Element tau_k = e.getValue();
            DataBlock block = blocks.get(k);

            Element omega_k = pairing.getZr().newZeroElement();
            for (Client client : clients) {
                Element omega_ki = h3(name + "||" + block.index).powZn(client.a_i);
                omega_k = omega_k.add(omega_ki);
            }

            eta_exp = eta_exp.add(tau_k.mul(omega_k));
        }

        Element eta = g.powZn(eta_exp);
        Element right2 = pairing.pairing(h2(name), eta);

        res[0] = left.isEqual(right1.mul(right2));

        return System.nanoTime() - start;
    }

    // ==================== 实验1 ====================
    static void experiment1() {
        System.out.println("\n实验一：分块数与挑战数对性能的影响");
        System.out.println("固定所有者数量 n = 10");
        System.out.println("========================================");
        System.out.printf("%-12s %-12s %-14s %-14s %-14s %-14s %-12s\n",
                "分块数", "挑战数", "TagGen(s)", "ProofGen(s)", "Verify(s)", "Transfer(s)", "审计结果");
        System.out.println("--------------------------------------------------------------------------------");

        // 关键修改：每个块数对应一个挑战数
        int[] blockCounts = {100, 200, 300, 400, 500, 600, 700, 800, 900, 1000};
        int[] challengeCounts = {10, 20, 30, 40, 50, 60, 70, 80, 90, 100};

        for (int i = 0; i < blockCounts.length; i++) {
            int nb = blockCounts[i];
            int nc = challengeCounts[i];

            try {
                // 创建数据块
                List<DataBlock> blocks = new ArrayList<>();
                for (int j = 0; j < nb; j++) blocks.add(new DataBlock(j));

                // 创建10个所有者
                List<Element> allR = new ArrayList<>();
                List<String> allIds = new ArrayList<>();
                for (int j = 0; j < 10; j++) {
                    allR.add(pairing.getZr().newRandomElement().getImmutable());
                    allIds.add("Owner" + j);
                }

                List<Client> owners = new ArrayList<>();
                for (int j = 0; j < 10; j++) {
                    owners.add(new Client(allIds.get(j), allR, allIds, j));
                }

                String name = "file.pdf";

                // TagGen
                long t1 = sigGen(blocks, owners, name);

                // 生成挑战
                Map<Integer, Element> chal = new HashMap<>();
                Set<Integer> idx = new HashSet<>();
                while (idx.size() < nc) idx.add(random.nextInt(nb));
                for (int k : idx) chal.put(k, pairing.getZr().newRandomElement().getImmutable());

                // ProofGen (AuditGen)
                Element[] proof = new Element[2];
                long t2 = auditGen(blocks, chal, proof);

                // Verify (AuditVerify)
                boolean[] res = new boolean[1];
                long t3 = auditVerify(proof[0], proof[1], chal, blocks, owners, name, res);

                // Transfer
                List<Element> newR = new ArrayList<>();
                List<String> newIds = new ArrayList<>();
                for (int j = 0; j < 10; j++) {
                    newR.add(pairing.getZr().newRandomElement().getImmutable());
                    newIds.add("NewOwner" + j);
                }
                List<Client> newOwners = new ArrayList<>();
                for (int j = 0; j < 10; j++) {
                    newOwners.add(new Client(newIds.get(j), newR, newIds, j));
                }
                long t4 = ownershipTransfer(blocks, owners, newOwners, name);

                System.out.printf("%-12d %-12d %-14.6f %-14.6f %-14.6f %-14.6f %-12s\n",
                        nb, nc, t1/1e9, t2/1e9, t3/1e9, t4/1e9, res[0] ? "通过" : "失败");

            } catch (Exception e) {
                System.out.printf("%-12d %-12d ERROR: %s\n", nb, nc, e.getMessage());
                e.printStackTrace();
            }
        }
    }

    // ==================== 实验2 ====================
    static void experiment2() {
        System.out.println("\n实验二：所有者数量对性能的影响");
        System.out.println("固定数据块数 N = 200");
        System.out.println("========================================");
        System.out.printf("%-12s %-20s %-20s\n", "人数", "TagGen(s)", "Transfer(s)");
        System.out.println("--------------------------------------------------");

        int[] ownerCounts = {5, 10, 15, 20, 25, 30, 35, 40, 45, 50};

        for (int no : ownerCounts) {
            try {
                List<DataBlock> blocks = new ArrayList<>();
                for (int i = 0; i < 200; i++) blocks.add(new DataBlock(i));

                // 旧所有者
                List<Element> oldR = new ArrayList<>();
                List<String> oldIds = new ArrayList<>();
                for (int i = 0; i < no; i++) {
                    oldR.add(pairing.getZr().newRandomElement().getImmutable());
                    oldIds.add("Old" + i);
                }
                List<Client> oldOwners = new ArrayList<>();
                for (int i = 0; i < no; i++) {
                    oldOwners.add(new Client(oldIds.get(i), oldR, oldIds, i));
                }

                // TagGen
                long t1 = sigGen(blocks, oldOwners, "file.pdf");

                // 新所有者
                List<Element> newR = new ArrayList<>();
                List<String> newIds = new ArrayList<>();
                for (int i = 0; i < no; i++) {
                    newR.add(pairing.getZr().newRandomElement().getImmutable());
                    newIds.add("New" + i);
                }
                List<Client> newOwners = new ArrayList<>();
                for (int i = 0; i < no; i++) {
                    newOwners.add(new Client(newIds.get(i), newR, newIds, i));
                }

                // Transfer
                long t2 = ownershipTransfer(blocks, oldOwners, newOwners, "file.pdf");

                System.out.printf("%-12d %-20.6f %-20.6f\n", no, t1/1e9, t2/1e9);

            } catch (Exception e) {
                System.out.printf("%-12d ERROR: %s\n", no, e.getMessage());
                e.printStackTrace();
            }
        }
    }

    public static void main(String[] args) {
        System.out.println("=========================================================================================================");
        System.out.println("论文28: CDA-MOT 完全真实复现");
        System.out.println("=========================================================================================================");

        System.out.println("\n初始化系统...");
        init();
        System.out.println("? 完成\n");

        experiment1();
        experiment2();

        System.out.println("\n=========================================================================================================");
        System.out.println("所有实验完成！");
        System.out.println("=========================================================================================================");
    }
}