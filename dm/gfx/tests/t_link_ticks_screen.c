// The strong front_screen_max_fps for t_link_ticks.m: the graphics layer's weak default knows no screen.
extern int test_screen_hz;
int front_screen_max_fps(void) { return test_screen_hz; }
