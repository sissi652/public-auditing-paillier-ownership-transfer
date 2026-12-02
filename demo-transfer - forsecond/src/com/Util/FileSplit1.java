package com.Util;

import java.io.*;

public class FileSplit1 {

    /**
     * 文件按块大小来分块，最后统计出文件块数n=blockCount
     * @param src 输入文件路径
     * @param dest 输出文件夹路径
     */
    public static int FileSplit1(String src, String dest) {

        int blockSize = 4096; // 每个块大小（字节）KB
        int blockCount = 0; // 文件分的块数n
        try (FileInputStream fis = new FileInputStream(src);
             BufferedInputStream bis = new BufferedInputStream(fis)) {
            File outputDir = new File(dest);
            if (!outputDir.exists()) {
                outputDir.mkdirs();
            }

            byte[] buffer = new byte[blockSize];
            int bytesRead;

            while ((bytesRead = bis.read(buffer)) != -1) {
                String outputFilePath = dest + "/block-" + (++blockCount) + ".txt";
                try (FileOutputStream fos = new FileOutputStream(outputFilePath);
                     BufferedOutputStream bos = new BufferedOutputStream(fos)) {
                    bos.write(buffer, 0, bytesRead);
                }
            }
//            System.out.println("——分块完成——");
        } catch (IOException e) {
            e.printStackTrace();
        }
        //System.out.println("文件块数n："+ blockCount );
        return blockCount;
    }

}