package com.Util;

public class printBinary {

	// 输出二进制
	public static String printBinary(byte[] keyBytes) {
		int n=0;
		System.out.println("Generated Symmetric Encryption Key: ");
		for (byte b : keyBytes) {
            System.out.print(byteToBinaryString(b) + " ");
            n=n+1;
            if(n==8){
            	System.out.println();
            }
        }
        System.out.println();
        return null;
    }
    public static String byteToBinaryString(byte b) {
        StringBuilder binaryString = new StringBuilder();
        for (int i = 7; i >= 0; i--) {
            binaryString.append((b >> i) & 1);
        }
        return binaryString.toString();
	}
	
}
