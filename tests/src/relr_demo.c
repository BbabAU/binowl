/* relr_demo.c — DT_RELR 样本源（M3.3② 定标用）
 * 形态复刻 11-30 实验：构造×2 + 析构×1（.init_array/.fini_array/__dso_handle 入口区）
 * + 8 个 .data.rel.ro 字符串指针（msgs×8）——恰是 RELR 打包主力。 */
#include <stdio.h>
static const char *msgs[8] = {"r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7"};
__attribute__((constructor)) static void c1(void) { msgs[0] = "init"; }
__attribute__((constructor)) static void c2(void) { msgs[1] = "init2"; }
__attribute__((destructor)) static void d1(void) { msgs[2] = "fini"; }
int main(void) {
    for (int i = 0; i < 8; i++) puts(msgs[i]);
    return 0;
}
