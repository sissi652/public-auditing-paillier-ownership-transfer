package com.Util;

public class Elements {  
    private String value;  
  
    // 构造函数，用于从String创建Element  
    public Elements(String value) {  
        this.value = value;  
    }  
  
    // 获取Element的String表示  
    @Override  
    public String toString() {  
        return value;  
    }  
  
    // 静态方法，用于从String创建Element（工厂方法）  
    public static Elements fromString(String value) {  
        return new Elements(value);  
    }  
  
    // 获取Element的内部值（如果需要的话）  
    public String getValue() {  
        return value;  
    }  
  
    // 设置Element的内部值（如果需要修改）  
    public void setValue(String value) {  
        this.value = value;  
    }  
}
