import { getEmployee } from '@/lib/db';
import { requireSession } from '@/lib/auth';

export default async function EmployeePage({ params }: { params: Promise<{ id: string }> }) {
  const session = await requireSession();
  const { id } = await params;
  if (id !== session.sub && session.role === 'employee') return <main>Not allowed.</main>;
  const employee = await getEmployee(id);
  return (
    <main>
      <h1>{employee.name}</h1>
      <section>{employee.notes}</section>
    </main>
  );
}
