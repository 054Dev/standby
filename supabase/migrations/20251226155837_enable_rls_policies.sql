-- Enable RLS and allow owners (authenticated users) to insert/select/update/delete only their rows.

ALTER TABLE public.customers ENABLE ROW LEVEL SECURITY;

-- Allow authenticated users to SELECT their own rows
CREATE POLICY "Customers select - owner only"
  ON public.customers
  FOR SELECT
  USING ( user_id = auth.uid() );

-- Allow authenticated users to INSERT only rows that set user_id = auth.uid()
CREATE POLICY "Customers insert - set owner"
  ON public.customers
  FOR INSERT
  WITH CHECK ( user_id = auth.uid() );

-- Allow authenticated users to UPDATE only their own rows
CREATE POLICY "Customers update - owner only"
  ON public.customers
  FOR UPDATE
  USING ( user_id = auth.uid() )
  WITH CHECK ( user_id = auth.uid() );

-- Allow authenticated users to DELETE only their own rows
CREATE POLICY "Customers delete - owner only"
  ON public.customers
  FOR DELETE
  USING ( user_id = auth.uid() );

ALTER TABLE public.user_roles ENABLE ROW LEVEL SECURITY;

-- Allow authenticated users to read their own roles
CREATE POLICY "UserRoles select - owner only"
  ON public.user_roles
  FOR SELECT
  USING ( user_id = auth.uid() );

-- Allow authenticated users to INSERT only rows that set user_id = auth.uid()
CREATE POLICY "UserRoles insert - set owner"
  ON public.user_roles
  FOR INSERT
  WITH CHECK ( user_id = auth.uid() );

-- Do NOT allow anonymous client inserts/updates directly if these are admin-managed.
-- Provide a secure RPC for backend-managed inserts:

CREATE FUNCTION public.add_user_role(p_user_id uuid, p_role text) RETURNS void AS $$
BEGIN
  INSERT INTO public.user_roles(user_id, role) VALUES (p_user_id, p_role);
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- Make sure the function owner is a role that can bypass RLS (e.g. postgres)
ALTER FUNCTION public.add_user_role(uuid, text) OWNER TO postgres;

-- Grant execute to your API role (or anon if you deliberately want client to call it)
GRANT EXECUTE ON FUNCTION public.add_user_role(uuid, text) TO authenticated;