//
//  peace_esp.h
//  lara
//
//  Created by 娇dkxocc2012 李uxuf on 2026/8/6.
//
#ifndef peace_esp_h
#define peace_esp_h

#include <stdbool.h>

bool peace_esp_init(void);
void peace_esp_shutdown(void);
void peace_esp_run(double interval);
void peace_esp_tick(void);
void peace_esp_set_enabled(bool enabled);
bool peace_esp_is_enabled(void);
void peace_esp_dump_stats(void);

#endif
