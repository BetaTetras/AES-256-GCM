#include <stdio.h>

#include "../AES.h"

int main(){
    char* path = "C:\\Users\\grego\\Documents\\dev\\C\\AES-256-GCM\\test\\Miia.jpg";
    int state;
    
    state = AES_GCM_Decrypt_File(path,"TEST");
    if(state != 0){
        printf("Error : %d\n",state);
    }


    return 1;
}