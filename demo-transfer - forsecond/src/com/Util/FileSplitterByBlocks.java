package com.Util;

import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;

public class FileSplitterByBlocks {  
  
    /**  
     * 将文件按块数量分割  
     *  
     * @param sourceFilePath 源文件路径  
     * @param blockCount     块的数量  
     * @param outputDir      输出目录，用于存放分割后的文件  
     * @throws IOException 如果发生I/O错误  
     */  
    public static void splitFileByBlocks(String sourceFilePath, int blockCount, String outputDir) throws IOException {  
        FileInputStream fis = new FileInputStream(sourceFilePath);  
        long fileSize = fis.available(); // 获取文件大小（注意：在某些情况下可能不准确）  
        long blockSizeInBytes = fileSize / blockCount; // 计算每个块应该包含的字节数  
  
        byte[] buffer = new byte[1024 * 1024]; // 使用一个较大的缓冲区以提高效率  
        int bytesRead;  
        long totalBytesRead = 0;  
        int currentBlock = 1;  
        FileOutputStream fos = null;
        try
        {  
            while ((bytesRead = fis.read(buffer)) != -1) {  
                if (fos == null || (totalBytesRead / blockSizeInBytes) >= currentBlock) {  
                    // 如果当前块已写满或还未创建fos，则创建新的fos  
                    if (fos != null) 
                    {  
                        fos.close();  
                    }  
                    fos = new FileOutputStream(String.format("%s/part-%03d.txt", outputDir, currentBlock++));  
                }  
  
                // 写入到当前块，但注意可能不需要写入整个缓冲区  
                int bytesToWrite = (int) Math.min(bytesRead, blockSizeInBytes - (totalBytesRead % blockSizeInBytes));  
                fos.write(buffer, 0, bytesToWrite);  
  
                totalBytesRead += bytesRead;  
            }  
        } finally {  
            if (fis != null) {  
                fis.close();  
            }  
            // 注意：fos在while循环中已经被适当地关闭了  
        }  
    }  
  
    public static void main(String[] args) {  
        String sourceFilePath = "E:/porprf_splitfile.txt"; // 替换为你的文件路径  
        int blockCount = 20; // 假设你想要分成10块  
        String outputDir = "E:/test2"; // 替换为你的输出目录路径  
  
        try {  
            splitFileByBlocks(sourceFilePath, blockCount, outputDir);  
            System.out.println("文件按块数量分割完成。");  
        } catch (IOException e) {  
            e.printStackTrace();  
        }  
    }  
}
