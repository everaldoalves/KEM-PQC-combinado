#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
// Somente para ensaio. Campos HQC artificiais, sem segredos reais.
static unsigned char T[25000],H[32],P[32],M[32],R[32],A[32],B[32];
EVP_MAC *mac;
double now(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec*1e6+t.tv_nsec/1e3;}
void combine(int n,unsigned char *m,unsigned char *out){
 unsigned char v[3][32];
 for(int i=0;i<3;i++){
 char *s=i==2?"HM2-P":i?"HM2-M":"HM2-H";
 size_t len=32; OSSL_PARAM p[]={OSSL_PARAM_construct_size_t(OSSL_MAC_PARAM_SIZE,&len),OSSL_PARAM_construct_octet_string(OSSL_MAC_PARAM_CUSTOM,s,5),OSSL_PARAM_construct_end()};
 EVP_MAC_CTX *c=EVP_MAC_CTX_new(mac); size_t z=0;
 assert(c && EVP_MAC_init(c,i==2?P:i?m:H,32,p)>0 && EVP_MAC_update(c,T,n)>0 && EVP_MAC_final(c,v[i],&z,32)>0 && z==32);
 EVP_MAC_CTX_free(c);}
 for(int j=0;j<32;j++)out[j]=v[0][j]^v[1][j]^v[2][j];
}
int main(void){
 mac=EVP_MAC_fetch(NULL,"KMAC-256",NULL);assert(mac);
 puts("perfil,lote,enc_us,dec_us,comb_us");
 for(int i=0;i<3;i++){
 int h=(int[]){2241,4514,7237}[i],f=(int[]){4433,8978,14421}[i],p=(int[]){800,1184,1568}[i],d=(int[]){768,1088,1568}[i],n=98+h+f+p+d;
 char *name=(char*[]){"ML-KEM-512","ML-KEM-768","ML-KEM-1024"}[i];
 memset(T,0,n);T[0]=2;T[1]=1+2*i;
 for(int j=0;j<32;j++){H[j]=j;M[j]=32+j;P[j]=64+j;}
 combine(n,M,A);fprintf(stderr,"%d ",T[1]);for(int j=0;j<32;j++)fprintf(stderr,"%02x",A[j]);fputc(10,stderr);
 EVP_PKEY *k=EVP_PKEY_Q_keygen(NULL,NULL,name);assert(k);
 size_t z; assert(EVP_PKEY_get_octet_string_param(k,OSSL_PKEY_PARAM_PUB_KEY,T+98+h,p,&z)&&z==p);
 EVP_PKEY_CTX *e=EVP_PKEY_CTX_new(k,NULL),*r=EVP_PKEY_CTX_new(k,NULL);
 assert(EVP_PKEY_encapsulate_init(e,NULL)>0 && EVP_PKEY_decapsulate_init(r,NULL)>0);
 unsigned char *ct=T+n-d;size_t l=d,u=32;
 for(int b=0;b<=31;b++){
 double t=now();
 for(int j=0;j<200;j++)assert(EVP_PKEY_encapsulate(e,ct,&l,M,&u)>0 && l==d && u==32);
 double a=now();
 for(int j=0;j<200;j++)assert(EVP_PKEY_decapsulate(r,R,&u,ct,l)>0 && u==32);
 double x=now();
 for(int j=0;j<200;j++)combine(n,M,A);
 double y=now();combine(n,R,B);assert(!memcmp(A,B,32)&&!memcmp(M,R,32));
 int offsets[]={0,1,2,18,34,66,98,98+h,98+h+p,n-d};
 for(int j=0;j<10;j++){T[offsets[j]]^=1;combine(n,M,B);assert(memcmp(A,B,32));T[offsets[j]]^=1;}
 for(int j=0;j<3;j++){unsigned char *key=j==0?H:j==1?M:P;key[0]^=1;combine(n,M,B);assert(memcmp(A,B,32));key[0]^=1;}
 if(b)printf("%d,%d,%.4f,%.4f,%.4f\n",1+2*i,b,(a-t)/200,(x-a)/200,(y-x)/200);}
 EVP_PKEY_CTX_free(e);EVP_PKEY_CTX_free(r);EVP_PKEY_free(k);}
 EVP_MAC_free(mac);}
