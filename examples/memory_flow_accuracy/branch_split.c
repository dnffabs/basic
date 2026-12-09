typedef int (*Callback)(void);

static int target_a(void) { return 3; }
static int target_b(void) { return 7; }
static Callback volatile slot;

int main(int argc, char **argv)
{
    (void)argv;
    if (argc > 1) {
        slot = target_a;
        return slot();
    }
    slot = target_b;
    return slot();
}
