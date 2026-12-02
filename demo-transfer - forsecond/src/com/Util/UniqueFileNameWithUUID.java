package com.Util;

import java.io.BufferedWriter;
import java.io.FileWriter;
import java.io.IOException;  
//import java.util.UUID;  

public class UniqueFileNameWithUUID {  
    public static void writeToFile(String content, int blockCount) { 
    	
//    	int blockCount = 0; // 文件分的块数n
        String fileName = "result_" + (++blockCount) + ".txt";  
          
        
     // 指定文件路径和文件名  
        String filePath = "E:/test1/" + fileName; // 请替换为你的实际路径  
  
        // 使用try-with-resources语句自动关闭资源  
        try (BufferedWriter writer = new BufferedWriter(new FileWriter(filePath))) {  
            // 写入内容到文件  
            writer.write(content);  
            System.out.println("文件写入成功！");  
        } catch (IOException e) {  
            e.printStackTrace();  
            System.out.println("文件写入失败！");  
        }
//        try (BufferedWriter writer = new BufferedWriter(new FileWriter(fileName))) 
//        {  
//            writer.write(content);  
//            System.out.println("文件已写入: " + fileName);  
//        } catch (IOException e) {  
//            e.printStackTrace();  
//        }  
    }  
  
//    public static void main(String[] args) {  
//        writeToFile("这是文件内容...");  
//    }  
}
