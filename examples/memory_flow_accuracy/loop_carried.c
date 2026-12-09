typedef int (*Callback)(void);

static int target_a(void) { return 3; }
static int target_b(void) { return 7; }
static Callback volatile slot;

int main(void)
{
    slot = target_a;
    int result = 0;
    for (int iteration = 0; iteration < 2; ++iteration) {
        result += slot();
        slot = target_b;
    }
    return result;
}
