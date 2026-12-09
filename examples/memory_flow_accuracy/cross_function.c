typedef int (*Callback)(void);

static int target_a(void) { return 3; }
static int target_b(void) { return 7; }
static Callback volatile slot;

static void install_a(void) { slot = target_a; }
static void install_b(void) { slot = target_b; }

int main(void)
{
    install_a();
    int first = slot();
    install_b();
    int second = slot();
    return first + second;
}
